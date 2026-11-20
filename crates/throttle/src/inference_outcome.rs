//! Bounded outcome vocabulary. HTTP status, semantic completion, delivery and
//! accounting are separate facts. These labels never confer retry permission;
//! the serving retry owner also requires its pre-commit/effect fences.

use crate::quota::{SseSemanticTerminal, StreamUsage, UsageCompleteness};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Configuration,
    ClientAttachment,
    AuthHelper,
    Authentication,
    AccessDenied,
    Capacity,
    Quota,
    Connect,
    Timeout,
    Transport,
    HttpRejection,
    SemanticFailure,
    Incomplete,
    Malformed,
    Translation,
    Delivery,
    ResourcePressure,
    DaemonUnavailable,
    HarnessExit,
    IdentityPending,
    AmbiguousEffects,
    ObservationGap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureStage {
    Attachment,
    BeforeDispatch,
    UpstreamHeaders,
    UpstreamBody,
    DownstreamBody,
    Translation,
    Harness,
    Observation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectEvidence {
    NotDispatched,
    RejectedBeforeOutput,
    OutputObserved,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryAction {
    Complete,
    Backoff,
    RepairConfiguration,
    RefreshAuthentication,
    WaitForAccess,
    NativeResume,
    AwaitEvidence,
    Cancelled,
    ObserveOnly,
}

impl FailureKind {
    /// Strategy, not dispatch authority. In particular a timeout never proves
    /// that the upstream did not execute a hosted tool.
    pub const fn recovery(self) -> RecoveryAction {
        match self {
            Self::Configuration | Self::ClientAttachment => RecoveryAction::RepairConfiguration,
            Self::Authentication => RecoveryAction::RefreshAuthentication,
            Self::AccessDenied | Self::Quota => RecoveryAction::WaitForAccess,
            Self::AuthHelper
            | Self::Capacity
            | Self::Connect
            | Self::ResourcePressure
            | Self::DaemonUnavailable => RecoveryAction::Backoff,
            Self::HarnessExit => RecoveryAction::NativeResume,
            Self::ObservationGap => RecoveryAction::ObserveOnly,
            _ => RecoveryAction::AwaitEvidence,
        }
    }
}

/// Additive v1 request-log evidence. Predecessor records have `outcome: null`.
/// Usage completeness is not inferred from a numeric output count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptOutcome {
    pub version: u8,
    pub stage: FailureStage,
    pub failure: Option<FailureKind>,
    pub semantic_terminal: SseSemanticTerminal,
    pub usage_completeness: UsageCompleteness,
    pub clean_eof: bool,
    pub consumer_cancelled: Option<bool>,
    pub effect: EffectEvidence,
    pub recovery: RecoveryAction,
}

impl AttemptOutcome {
    pub fn body(
        terminal_required: bool,
        semantic_terminal: SseSemanticTerminal,
        usage_completeness: UsageCompleteness,
        usage: &StreamUsage,
    ) -> Self {
        let failure = if usage.consumer_cancelled == Some(true) {
            Some(FailureKind::Delivery)
        } else if matches!(semantic_terminal, SseSemanticTerminal::Failed(_)) {
            Some(FailureKind::SemanticFailure)
        } else if semantic_terminal == SseSemanticTerminal::Incomplete {
            Some(FailureKind::Incomplete)
        } else if usage_completeness == UsageCompleteness::Malformed {
            Some(FailureKind::Malformed)
        } else if !usage.clean_eof {
            Some(FailureKind::Transport)
        } else if terminal_required && semantic_terminal == SseSemanticTerminal::Absent {
            Some(FailureKind::Incomplete)
        } else {
            None
        };
        Self {
            version: 1,
            stage: if usage.consumer_cancelled == Some(true) {
                FailureStage::DownstreamBody
            } else {
                FailureStage::UpstreamBody
            },
            failure,
            semantic_terminal,
            usage_completeness,
            clean_eof: usage.clean_eof,
            consumer_cancelled: usage.consumer_cancelled,
            effect: if usage.delivered_output_observed && usage.delivered_output > 0 {
                EffectEvidence::OutputObserved
            } else {
                EffectEvidence::Unknown
            },
            recovery: if usage.consumer_cancelled == Some(true) {
                RecoveryAction::Cancelled
            } else if failure.is_none() {
                RecoveryAction::Complete
            } else {
                RecoveryAction::AwaitEvidence
            },
        }
    }

    /// BEY-7179 (WP-1 step 2): an attempt the serving retry owner replaced
    /// after a complete pre-content failure, before any byte reached the
    /// client. A typed provider error event is a rejection before output; a
    /// transport cut leaves the upstream effect unknown. Its usage is not
    /// final: the inspector retains none, and the paid hold, if any, is
    /// booked in full by the caller.
    pub fn replaced_before_content(
        semantic_terminal: SseSemanticTerminal,
        usage: &StreamUsage,
    ) -> Self {
        let rejected = matches!(semantic_terminal, SseSemanticTerminal::Failed(_));
        Self {
            version: 1,
            stage: FailureStage::UpstreamBody,
            failure: Some(if rejected {
                FailureKind::SemanticFailure
            } else {
                FailureKind::Transport
            }),
            semantic_terminal,
            usage_completeness: if usage.clean_eof {
                UsageCompleteness::Absent
            } else {
                UsageCompleteness::StreamError
            },
            clean_eof: usage.clean_eof,
            consumer_cancelled: usage.consumer_cancelled,
            effect: if rejected {
                EffectEvidence::RejectedBeforeOutput
            } else {
                EffectEvidence::Unknown
            },
            recovery: RecoveryAction::Backoff,
        }
    }

    pub fn http(status: u16, dispatched: bool) -> Self {
        let failure = match status {
            401 => FailureKind::Authentication,
            403 => FailureKind::AccessDenied,
            429 | 503 | 529 => FailureKind::Capacity,
            0 => FailureKind::Transport,
            _ => FailureKind::HttpRejection,
        };
        Self {
            version: 1,
            stage: if dispatched {
                FailureStage::UpstreamHeaders
            } else {
                FailureStage::BeforeDispatch
            },
            failure: Some(failure),
            semantic_terminal: SseSemanticTerminal::Absent,
            usage_completeness: UsageCompleteness::Absent,
            clean_eof: false,
            consumer_cancelled: None,
            effect: if dispatched {
                EffectEvidence::Unknown
            } else {
                EffectEvidence::NotDispatched
            },
            recovery: failure.recovery(),
        }
    }
}

/// Fixed per-pool resident counters. Each axis is independent: a completed
/// generation can also have cancelled delivery and definitive usage.
#[derive(Debug, Clone, Default, Serialize)]
pub struct OutcomeCounters {
    pub semantic_completed: u64,
    pub semantic_failed: u64,
    pub semantic_incomplete: u64,
    pub semantic_absent: u64,
    pub usage_definitive: u64,
    pub usage_absent: u64,
    pub usage_malformed: u64,
    pub usage_partial: u64,
    pub usage_stream_error: u64,
    pub usage_dropped: u64,
    pub delivery_clean_eof: u64,
    pub delivery_cancelled: u64,
    pub delivery_interrupted: u64,
    pub delivery_unknown: u64,
    pub shutdown_cancelled: u64,
}
impl OutcomeCounters {
    pub(crate) fn record(
        &mut self,
        outcome: &AttemptOutcome,
        origin: Option<crate::request_timing::CancellationOrigin>,
    ) {
        let semantic = match outcome.semantic_terminal {
            SseSemanticTerminal::Completed => &mut self.semantic_completed,
            SseSemanticTerminal::Failed(_) => &mut self.semantic_failed,
            SseSemanticTerminal::Incomplete => &mut self.semantic_incomplete,
            SseSemanticTerminal::Absent => &mut self.semantic_absent,
        };
        *semantic = semantic.saturating_add(1);
        let usage = match outcome.usage_completeness {
            UsageCompleteness::Definitive => &mut self.usage_definitive,
            UsageCompleteness::Absent => &mut self.usage_absent,
            UsageCompleteness::Malformed => &mut self.usage_malformed,
            UsageCompleteness::Partial => &mut self.usage_partial,
            UsageCompleteness::StreamError => &mut self.usage_stream_error,
            UsageCompleteness::Dropped => &mut self.usage_dropped,
        };
        *usage = usage.saturating_add(1);
        let delivery = if outcome.clean_eof {
            &mut self.delivery_clean_eof
        } else if outcome.consumer_cancelled == Some(true) {
            &mut self.delivery_cancelled
        } else if outcome.consumer_cancelled == Some(false) {
            &mut self.delivery_interrupted
        } else {
            &mut self.delivery_unknown
        };
        *delivery = delivery.saturating_add(1);
        if origin == Some(crate::request_timing::CancellationOrigin::Shutdown) {
            self.shutdown_cancelled = self.shutdown_cancelled.saturating_add(1);
        }
    }
}

// ---------------------------------------------------------------------------
// Request lineage: WP-6 logical-turn diagnostics (BEY-7192) and WP-8 step 0
// attribution telemetry (BEY-7213).
// ---------------------------------------------------------------------------
//
// Metadata only. Every field is a bounded enum, a small integer, the proxy's
// own request id, or a fixed-length digest scoped to the presented credential.
// No prompt, tool output, transcript byte, credential, credit token, raw
// prompt id, raw Codex turn id or `x-claude-code-prev-tool-durations` value is
// stored. Hint headers are client-asserted, so everything here is ATTRIBUTION
// ONLY: it never feeds admission, fairness keys, routing, spill, holds,
// pricing, settlement, entitlement or the classifier gate. The source test
// `diagnostics_fields_are_attribution_only` pins that boundary.

/// Version of [`RequestLineage`], additive inside `RequestLog`.
pub const REQUEST_LINEAGE_VERSION: u8 = 1;
/// Largest `x-codex-turn-metadata` value that is parsed at all (WP-8 step 0).
pub const CODEX_TURN_METADATA_MAX_BYTES: usize = 8 * 1024;
/// Largest hint token (class, compaction, originator, `x-app`) read.
const HINT_TOKEN_MAX_BYTES: usize = 64;
/// Largest raw turn identifier digested into a turn key.
const TURN_ID_MAX_BYTES: usize = 128;
/// Hex characters kept from the scoped turn digest (64 bits).
pub const TURN_KEY_HEX_LEN: usize = 16;

/// Client-asserted request class. `unknown` means no hint was sent; `other`
/// means a hint was sent with a value this build does not recognise. Claude
/// Code 2.1.310 sends exactly `main`, `subagent`, `workflow`, `compaction`,
/// `auxiliary` and `side_reply` (SOURCE-OBSERVED); the other classes are
/// derived from Codex headers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestClass {
    Main,
    Subagent,
    Workflow,
    Compaction,
    Auxiliary,
    SideReply,
    Title,
    Recap,
    Review,
    Memory,
    Prewarm,
    Guardian,
    Other,
    #[default]
    #[serde(other)]
    Unknown,
}

impl RequestClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Main => "main",
            Self::Subagent => "subagent",
            Self::Workflow => "workflow",
            Self::Compaction => "compaction",
            Self::Auxiliary => "auxiliary",
            Self::SideReply => "side_reply",
            Self::Title => "title",
            Self::Recap => "recap",
            Self::Review => "review",
            Self::Memory => "memory",
            Self::Prewarm => "prewarm",
            Self::Guardian => "guardian",
            Self::Other => "other",
        }
    }
}

/// Claude Code's compaction kind, carried by `x-claude-code-compaction` (this
/// request is a compaction) and `x-claude-code-context-compacted` (a
/// compaction preceded this request). Claude Code 2.1.310 sends `auto`,
/// `manual` or `reactive` (SOURCE-OBSERVED); any other value is `other`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionTrigger {
    Auto,
    Manual,
    Reactive,
    #[default]
    #[serde(other)]
    Other,
}

/// Claude Code's `x-claude-code-agent-type`, a bounded label. Claude Code
/// 2.1.310 sends `teammate`, `custom` (every custom agent name is collapsed
/// client-side) or a built-in agent name (SOURCE-OBSERVED). Only the known
/// built-in names below are kept; any other value is `other` and is never
/// stored raw.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentType {
    Teammate,
    Custom,
    GeneralPurpose,
    Explore,
    Plan,
    StatuslineSetup,
    ClaudeCodeGuide,
    Fork,
    WorkflowSubagent,
    Worker,
    Other,
    #[default]
    #[serde(other)]
    Unknown,
}

/// Coarse client origin from Codex `originator` or Claude Code `x-app`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientOrigin {
    CodexCli,
    CodexExec,
    CodexVscode,
    CodexOther,
    ClaudeCli,
    ClaudeBackground,
    Other,
    #[default]
    #[serde(other)]
    Unknown,
}

impl ClientOrigin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::CodexCli => "codex_cli",
            Self::CodexExec => "codex_exec",
            Self::CodexVscode => "codex_vscode",
            Self::CodexOther => "codex_other",
            Self::ClaudeCli => "claude_cli",
            Self::ClaudeBackground => "claude_background",
            Self::Other => "other",
        }
    }
}

/// Prompt-cache TTL class the request DECLARED through `cache_control`
/// breakpoints. `none` means no breakpoint (Codex Responses caches without
/// declaring one); `unknown` means the body was not parsed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CacheTtlClass {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "5m")]
    FiveMinutes,
    #[serde(rename = "1h")]
    OneHour,
    #[serde(rename = "mixed")]
    Mixed,
    #[default]
    #[serde(rename = "unknown")]
    #[serde(other)]
    Unknown,
}

impl CacheTtlClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::None => "none",
            Self::FiveMinutes => "5m",
            Self::OneHour => "1h",
            Self::Mixed => "mixed",
        }
    }
}

/// Why the attempt's account was chosen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteReason {
    /// The binding the request found before selection served it.
    StickyHit,
    /// A binding existed but another account served (saturation, drain,
    /// cooling or exclusion of the bound account).
    StickyYield,
    /// No binding existed: the routing strategy picked.
    Strategy,
    /// An earlier account of this request refused or failed.
    Rotation,
    /// Paid lane because no subscription account was selectable.
    Spill,
    /// Paid lane preferred (warm start or controller overflow preference).
    Overflow,
    /// An operator-configured model fallback rewrote the request.
    Fallback,
    /// The operator pin served.
    Pinned,
    /// A last-resort reservation fixed the account. A carried dispatch pins
    /// only the model, so it is not `forced`.
    Forced,
    /// The native route (`hv.inference/1`) refused the request before any
    /// account was chosen; the row carries the receipt (BEY-7522 wave 1 PR 3).
    Refused,
    /// The native route's caller hung up before the response head: the serve
    /// loop's work was abandoned and released, the call is not completed,
    /// and its cost is unknown (no usage fact is minted). The row carries the
    /// receipt as far as it got (BEY-7522 wave 1 PR 3, Rocket! wire review).
    Interrupted,
    /// The native route dispatched the call and the serve loop answered
    /// without a stream (a non-2xx status before any body, or a capacity
    /// refusal): nothing was generated. The row carries the status, the
    /// receipt and the call's ingress identity (L24 A02).
    Unserved,
    /// Metadata re-served for a settled native operation. An audit row
    /// only, with no physical attempt and no second usage fact.
    Redelivered,
    #[default]
    #[serde(other)]
    Unknown,
}

impl RouteReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::StickyHit => "sticky_hit",
            Self::StickyYield => "sticky_yield",
            Self::Strategy => "strategy",
            Self::Rotation => "rotation",
            Self::Spill => "spill",
            Self::Overflow => "overflow",
            Self::Fallback => "fallback",
            Self::Pinned => "pinned",
            Self::Forced => "forced",
            Self::Refused => "refused",
            Self::Interrupted => "interrupted",
            Self::Unserved => "unserved",
            Self::Redelivered => "redelivered",
        }
    }
}

/// Facts the serve loop already holds when it records an attempt. Building
/// a [`RouteReason`] from them is pure labelling.
#[derive(Debug, Clone, Copy)]
pub struct RouteFacts<'a> {
    pub account: &'a str,
    /// Sticky/affinity binding observed before selection.
    pub binding: Option<&'a str>,
    /// Operator pin observed before selection.
    pub pinned: Option<&'a str>,
    /// An earlier account of this request was excluded after a failure.
    pub rotated: bool,
    pub paid: bool,
    /// The paid-lane preference the selection itself acted on (warm start
    /// or the spill lottery's one draw), never a second draw.
    pub paid_preferred: bool,
    pub model_fallback: bool,
    pub forced: bool,
}

impl RouteFacts<'_> {
    pub fn reason(&self) -> RouteReason {
        if self.forced {
            RouteReason::Forced
        } else if self.paid {
            if self.paid_preferred {
                RouteReason::Overflow
            } else {
                RouteReason::Spill
            }
        } else if self.model_fallback {
            RouteReason::Fallback
        } else if self.rotated {
            RouteReason::Rotation
        } else if self.pinned == Some(self.account) {
            RouteReason::Pinned
        } else {
            match self.binding {
                Some(bound) if bound == self.account => RouteReason::StickyHit,
                Some(_) => RouteReason::StickyYield,
                None => RouteReason::Strategy,
            }
        }
    }
}

/// Where a logical-turn identity came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnSource {
    /// Claude Code `x-claude-code-prompt-id` (one user prompt).
    ClaudePromptId,
    /// Codex `x-codex-turn-metadata.turn_id`.
    CodexTurnMetadata,
    /// No explicit turn identity: cross-request joins are unknown.
    #[default]
    #[serde(other)]
    None,
}

impl TurnSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ClaudePromptId => "claude_prompt_id",
            Self::CodexTurnMetadata => "codex_turn_metadata",
        }
    }
}

/// The authorization scope a turn key was digested under.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationScope {
    /// The listener accepted a credential; its reference scopes the key.
    Credential,
    /// No credential reference (a `local_open` listener): one shared scope.
    Anonymous,
    #[default]
    #[serde(other)]
    Unknown,
}

/// What this record observed about the attempt's paid liability.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettlementStatus {
    /// Subscription/included lane: no paid hold exists.
    Included,
    /// Settled from an exact, provider-complete actual.
    Exact,
    /// Settled from a conservatively priced actual.
    Conservative,
    /// No admissible actual: the reservation's hold was booked. The true
    /// cost is unresolved; the hold is retained.
    Held,
    /// A paid liability exists but no settlement terminal was observed. A
    /// parked paid attempt is `unresolved` under its own attempt identity:
    /// no later attempt of the request settles its reservation.
    Unresolved,
    /// Predecessor row, or a site that reports no settlement.
    #[default]
    #[serde(other)]
    Unknown,
}

/// One record's settlement evidence: status and the settled micro-dollars
/// (the hold for `held`, absent unless a settlement happened), and whether
/// the record is a parked attempt of a request that continues.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SettlementObservation {
    pub status: SettlementStatus,
    pub cost_micros: Option<u64>,
    pub parked: bool,
}

impl SettlementObservation {
    /// `liable`: the attempt ran on a paid lane or held a budget
    /// reservation. A liable attempt without a settlement is `unresolved`,
    /// never `included` and never a zero cost.
    pub fn observe(liable: bool, settlement: Option<&crate::state::BudgetSettlement>) -> Self {
        match settlement {
            Some(settlement) => Self {
                status: if settlement.held {
                    SettlementStatus::Held
                } else if settlement.conservative {
                    SettlementStatus::Conservative
                } else {
                    SettlementStatus::Exact
                },
                cost_micros: crate::pricing::usd_to_micros(settlement.cost_usd)
                    .ok()
                    .map(|micros| micros.0),
                parked: false,
            },
            None if liable => Self {
                status: SettlementStatus::Unresolved,
                cost_micros: None,
                parked: false,
            },
            None => Self {
                status: SettlementStatus::Included,
                cost_micros: None,
                parked: false,
            },
        }
    }

    /// A parked attempt whose request continues. The serve loop carries no
    /// reservation across the retry, so a later attempt never settles this
    /// one: a liable parked attempt stays `unresolved` under its own attempt
    /// identity, and an included one stays `included`.
    pub fn parked(liable: bool) -> Self {
        Self {
            parked: true,
            ..Self::observe(liable, None)
        }
    }
}

/// Additive v1 lineage carried by `RequestLog.lineage`. Predecessor rows have
/// no lineage; every field defaults to its unknown value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestLineage {
    #[serde(default)]
    pub version: u8,
    /// Proxy request id shared by every upstream attempt of one request.
    #[serde(default)]
    pub request_id: String,
    /// The settled original whose metadata this redelivery re-serves.
    /// Absent on predecessor rows and on every physical attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_request_id: Option<String>,
    /// One-based upstream attempt number; `0` is unknown.
    #[serde(default)]
    pub upstream_attempt: u16,
    /// Credential-scoped digest of an explicit logical-turn identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_key: Option<String>,
    #[serde(default)]
    pub turn_source: TurnSource,
    #[serde(default)]
    pub correlation: CorrelationScope,
    /// Client SDK retry counter (`x-stainless-retry-count`) when sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_retry: Option<u8>,
    #[serde(default)]
    pub request_class: RequestClass,
    #[serde(default)]
    pub agent_type: AgentType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction: Option<CompactionTrigger>,
    /// Kind of the compaction that preceded this request, when announced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_compacted: Option<CompactionTrigger>,
    #[serde(default)]
    pub client_origin: ClientOrigin,
    #[serde(default)]
    pub cache_ttl: CacheTtlClass,
    #[serde(default)]
    pub route: RouteReason,
    #[serde(default)]
    pub settlement: SettlementStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_cost_micros: Option<u64>,
    /// A parked attempt of a request that continued: its liability keeps
    /// the attempt's own identity and no later attempt settles it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub parked: bool,
    /// The native route's controls receipt (`hv.inference/1`, BEY-7522 wave 1
    /// PR 3): what Throttle forwarded, refused and stripped of the request's
    /// controls, and each reasoning part's disposition. Absent on every
    /// other route and on predecessor rows (read as unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controls: Option<hv_contracts::ports::inference::ControlsReceipt>,
    /// The engine's operation id of a native-route call, stable across its
    /// retries (the run-receipt join key, bwllaming/hypervibe#196): on the
    /// row a caller's hang-up before the head leaves (team wave PR 5).
    /// Absent on every other row and on predecessor rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// The native route's ingress identity (L24 A02, DUR-14, DR-20): the
    /// request class, principal, attribution and immutable payload digest
    /// the route received, on every row of a native-route call (each
    /// attempt, a refusal before dispatch, a hang-up before the head).
    /// Absent on every other route and on predecessor rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress: Option<NativeIngress>,
}

/// The ingress identity of one native-route call (`hv.inference/1`; L24
/// A02, DUR-14, DR-20), stamped on every request-log row of that call so
/// each row, and through it each physical attempt, is bound to the one
/// request record the route opened. With `RequestLineage.operation_id` and
/// `RequestLineage.request_id` it is the record the route's operation index
/// falls back to when its in-memory entry is gone (eviction or restart):
/// that read is the only one, and it makes no external effect and no model
/// call. Attribution only otherwise: it feeds no routing, admission,
/// pricing or settlement decision of the serve loop.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeIngress {
    /// The request's `request_class`, its contract wire spelling exactly as
    /// received (`main`, `subagent`, ...).
    #[serde(default)]
    pub request_class: String,
    /// The principal the admitted connection speaks for (`local:<uid>`, or
    /// the remote listener's `<kind>:<id>@<org>`); never a credential. It
    /// scopes the operation: the same `operation_id` under another
    /// principal is another operation.
    #[serde(default)]
    pub principal: String,
    /// The request's unsigned `Attribution` members, as received.
    #[serde(default)]
    pub attribution: hv_contracts::ports::inference::Attribution,
    /// `sha256:<hex>` over the request frame's bytes exactly as the route
    /// received them, computed once before the request is decoded.
    #[serde(default)]
    pub payload_digest: String,
    /// The row's call holds its operation: it was handed to the serve loop
    /// (it may have reached a provider) and did not end without a stream.
    /// `false` on a row refused before dispatch and on a row the serve loop
    /// answered without a stream (`unserved`), neither of which holds it.
    #[serde(default)]
    pub holds_operation: bool,
    /// The catalogue revision the request named
    /// (`InferenceRequest::catalog_revision`), in decimal text. The route
    /// holds a request that sets a control to its current revision, and an
    /// engine refused for it reads the catalogue again and sends the same
    /// operation once more (VIBE-3561): the refused request's row and the
    /// dispatched one then show which revision each named. Empty on
    /// predecessor rows (read as unknown).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub catalog_revision: String,
}

impl RequestLineage {
    /// The usage-fact identity this record's liability belongs to: the
    /// request id for a terminal, the attempt's refusal id for a parked
    /// attempt, `None` when nothing is liable.
    pub fn settlement_identity(&self) -> Option<String> {
        match self.settlement {
            SettlementStatus::Included => None,
            _ if self.request_id.is_empty() => None,
            _ if self.parked => Some(crate::usage_fact::UsageFact::refusal_event_id(
                &self.request_id,
                u32::from(self.upstream_attempt.saturating_sub(1)),
            )),
            _ => Some(self.request_id.clone()),
        }
    }
}

/// Compact, settlement-free rendering for the `request outcome` log line.
pub struct LineageDisplay<'a> {
    hints: &'a ClientHints,
    upstream_attempt: u16,
    route: RouteReason,
}

impl std::fmt::Display for LineageDisplay<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "attempt={} class={} origin={} ttl={} route={} turn={}",
            self.upstream_attempt,
            self.hints.request_class.as_str(),
            self.hints.client_origin.as_str(),
            self.hints.cache_ttl.as_str(),
            self.route.as_str(),
            self.hints.turn_key.as_deref().unwrap_or("-"),
        )
    }
}

/// Client hints read once in the shared serve prologue, where request
/// identity is established. Nothing new is forwarded upstream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHints {
    turn_key: Option<String>,
    turn_source: TurnSource,
    correlation: CorrelationScope,
    native_retry: Option<u8>,
    request_class: RequestClass,
    agent_type: AgentType,
    compaction: Option<CompactionTrigger>,
    context_compacted: Option<CompactionTrigger>,
    client_origin: ClientOrigin,
    cache_ttl: CacheTtlClass,
}

/// The three `x-codex-turn-metadata` keys read. Every other key (workspace
/// and installation identity, tool inventories) is skipped, never retained.
#[derive(Deserialize)]
struct CodexTurnMetadata<'a> {
    #[serde(borrow, default)]
    turn_id: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    request_kind: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    thread_source: Option<std::borrow::Cow<'a, str>>,
}

fn header_token<'h>(
    headers: &'h axum::http::HeaderMap,
    name: &str,
    max_bytes: usize,
) -> Option<&'h str> {
    let value = headers.get(name)?.to_str().ok()?.trim();
    (!value.is_empty() && value.len() <= max_bytes && value.bytes().all(|b| b.is_ascii_graphic()))
        .then_some(value)
}

/// Claude Code 2.1.310's exact `x-claude-code-request-class` values.
fn claude_request_class(value: &str) -> RequestClass {
    match value {
        "main" => RequestClass::Main,
        "subagent" => RequestClass::Subagent,
        "workflow" => RequestClass::Workflow,
        "compaction" => RequestClass::Compaction,
        "auxiliary" => RequestClass::Auxiliary,
        "side_reply" => RequestClass::SideReply,
        _ => RequestClass::Other,
    }
}

/// Claude Code 2.1.310's compaction kinds, shared by the compaction and
/// context-compacted headers.
fn claude_compaction_kind(value: &str) -> CompactionTrigger {
    match value {
        "auto" => CompactionTrigger::Auto,
        "manual" => CompactionTrigger::Manual,
        "reactive" => CompactionTrigger::Reactive,
        _ => CompactionTrigger::Other,
    }
}

/// Claude Code 2.1.310's `x-claude-code-agent-type` values: `teammate`,
/// `custom`, or a built-in agent name.
fn claude_agent_type(value: &str) -> AgentType {
    match value {
        "teammate" => AgentType::Teammate,
        "custom" => AgentType::Custom,
        "general-purpose" => AgentType::GeneralPurpose,
        "Explore" => AgentType::Explore,
        "Plan" => AgentType::Plan,
        "statusline-setup" => AgentType::StatuslineSetup,
        "claude-code-guide" => AgentType::ClaudeCodeGuide,
        "fork" => AgentType::Fork,
        "workflow-subagent" => AgentType::WorkflowSubagent,
        "worker" => AgentType::Worker,
        _ => AgentType::Other,
    }
}

fn codex_subagent_class(value: &str) -> RequestClass {
    match value {
        "review" => RequestClass::Review,
        "compact" => RequestClass::Compaction,
        "memory_consolidation" => RequestClass::Memory,
        "guardian" => RequestClass::Guardian,
        _ => RequestClass::Subagent,
    }
}

fn codex_metadata_class(request_kind: Option<&str>, thread_source: Option<&str>) -> RequestClass {
    match request_kind {
        Some("compaction") => RequestClass::Compaction,
        Some("memory") => RequestClass::Memory,
        Some("prewarm") => RequestClass::Prewarm,
        Some("turn") | None => match thread_source {
            Some("thread_title") => RequestClass::Title,
            Some("system") => RequestClass::Recap,
            Some("subagent") => RequestClass::Subagent,
            Some("memory_consolidation") => RequestClass::Memory,
            Some("user") => RequestClass::Main,
            Some(_) => RequestClass::Other,
            None if request_kind.is_some() => RequestClass::Main,
            None => RequestClass::Other,
        },
        Some(_) => RequestClass::Other,
    }
}

fn codex_origin(value: &str) -> ClientOrigin {
    match value {
        "codex_cli_rs" => ClientOrigin::CodexCli,
        "codex_exec" => ClientOrigin::CodexExec,
        "codex_vscode" => ClientOrigin::CodexVscode,
        other if other.starts_with("codex") => ClientOrigin::CodexOther,
        _ => ClientOrigin::Other,
    }
}

/// One `cache_control` object's TTL: `Some(true)` for `1h`, `Some(false)` for
/// the default or any other TTL, `None` when the block declares no breakpoint.
fn breakpoint_ttl(block: &serde_json::Value) -> Option<bool> {
    let control = block.get("cache_control")?.as_object()?;
    Some(control.get("ttl").and_then(serde_json::Value::as_str) == Some("1h"))
}

/// Classify the declared `cache_control` TTLs of an Anthropic Messages body.
/// Structural and bounded: only the top level and the blocks of `system`,
/// `tools` and each message's `content` are inspected, never text.
pub fn declared_cache_ttl(parsed: Option<&serde_json::Value>) -> CacheTtlClass {
    let Some(value) = parsed.filter(|value| value.is_object()) else {
        return CacheTtlClass::Unknown;
    };
    let mut seen = [false; 2];
    let mut note = |ttl: Option<bool>| {
        if let Some(one_hour) = ttl {
            seen[usize::from(one_hour)] = true;
        }
    };
    note(breakpoint_ttl(value));
    for list in ["system", "tools"] {
        if let Some(blocks) = value.get(list).and_then(serde_json::Value::as_array) {
            blocks.iter().for_each(|block| note(breakpoint_ttl(block)));
        }
    }
    if let Some(messages) = value.get("messages").and_then(serde_json::Value::as_array) {
        for message in messages {
            if let Some(blocks) = message.get("content").and_then(serde_json::Value::as_array) {
                blocks.iter().for_each(|block| note(breakpoint_ttl(block)));
            }
        }
    }
    match seen {
        [false, false] => CacheTtlClass::None,
        [true, false] => CacheTtlClass::FiveMinutes,
        [false, true] => CacheTtlClass::OneHour,
        [true, true] => CacheTtlClass::Mixed,
    }
}

/// Digest an explicit turn identity under the presented credential's
/// reference, so the same raw id from two callers never joins and the raw id
/// is never stored.
pub fn scoped_turn_key(scope: Option<&str>, source: TurnSource, raw: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"throttle.request-lineage.turn.v1\0");
    hasher.update(scope.unwrap_or("anonymous").as_bytes());
    hasher.update(b"\0");
    hasher.update(source.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..TURN_KEY_HEX_LEN / 2])
}

impl ClientHints {
    /// Read the hints once. `codex` selects the Codex header family;
    /// `credential_ref` is the listener-accepted credential reference
    /// (`sha256:<hex>`), the scope of every turn key.
    pub fn from_ingress(
        codex: bool,
        headers: &axum::http::HeaderMap,
        parsed: Option<&serde_json::Value>,
        credential_ref: Option<&str>,
    ) -> Self {
        let mut hints = Self {
            correlation: if credential_ref.is_some() {
                CorrelationScope::Credential
            } else {
                CorrelationScope::Anonymous
            },
            ..Self::default()
        };
        let mut raw_turn: Option<(TurnSource, String)> = None;
        if codex {
            hints.cache_ttl = if parsed.is_some() {
                CacheTtlClass::None
            } else {
                CacheTtlClass::Unknown
            };
            hints.client_origin = header_token(headers, "originator", HINT_TOKEN_MAX_BYTES)
                .map_or(ClientOrigin::Unknown, codex_origin);
            let metadata = headers
                .get("x-codex-turn-metadata")
                .and_then(|value| value.to_str().ok())
                .filter(|value| value.len() <= CODEX_TURN_METADATA_MAX_BYTES);
            let parsed_metadata = metadata.map(serde_json::from_str::<CodexTurnMetadata<'_>>);
            let metadata_class = match &parsed_metadata {
                Some(Ok(metadata)) => {
                    if let Some(turn) = metadata
                        .turn_id
                        .as_deref()
                        .filter(|turn| !turn.is_empty() && turn.len() <= TURN_ID_MAX_BYTES)
                    {
                        raw_turn = Some((TurnSource::CodexTurnMetadata, turn.to_owned()));
                    }
                    Some(codex_metadata_class(
                        metadata.request_kind.as_deref(),
                        metadata.thread_source.as_deref(),
                    ))
                }
                Some(Err(_)) => Some(RequestClass::Other),
                None => None,
            };
            let oversized = headers.contains_key("x-codex-turn-metadata") && metadata.is_none();
            hints.request_class = if headers.contains_key("x-codex-guardian") {
                RequestClass::Guardian
            } else if let Some(subagent) =
                header_token(headers, "x-openai-subagent", HINT_TOKEN_MAX_BYTES)
            {
                codex_subagent_class(subagent)
            } else if let Some(class) = metadata_class {
                class
            } else if oversized || headers.contains_key("x-openai-subagent") {
                RequestClass::Other
            } else {
                RequestClass::Unknown
            };
        } else {
            hints.cache_ttl = declared_cache_ttl(parsed);
            hints.client_origin = match header_token(headers, "x-app", HINT_TOKEN_MAX_BYTES) {
                Some("cli") => ClientOrigin::ClaudeCli,
                Some("cli-bg") => ClientOrigin::ClaudeBackground,
                Some(_) => ClientOrigin::Other,
                None => ClientOrigin::Unknown,
            };
            hints.compaction =
                header_token(headers, "x-claude-code-compaction", HINT_TOKEN_MAX_BYTES)
                    .map(claude_compaction_kind);
            hints.context_compacted = header_token(
                headers,
                "x-claude-code-context-compacted",
                HINT_TOKEN_MAX_BYTES,
            )
            .map(claude_compaction_kind);
            hints.agent_type =
                header_token(headers, "x-claude-code-agent-type", HINT_TOKEN_MAX_BYTES)
                    .map_or(AgentType::Unknown, claude_agent_type);
            hints.request_class = if matches!(
                hints.compaction,
                Some(
                    CompactionTrigger::Auto
                        | CompactionTrigger::Manual
                        | CompactionTrigger::Reactive
                )
            ) {
                RequestClass::Compaction
            } else if let Some(class) =
                header_token(headers, "x-claude-code-request-class", HINT_TOKEN_MAX_BYTES)
            {
                claude_request_class(class)
            } else {
                RequestClass::Unknown
            };
            hints.native_retry = header_token(headers, "x-stainless-retry-count", 3)
                .and_then(|value| value.parse::<u8>().ok());
            if let Some(prompt) =
                header_token(headers, "x-claude-code-prompt-id", TURN_ID_MAX_BYTES)
            {
                raw_turn = Some((TurnSource::ClaudePromptId, prompt.to_owned()));
            }
        }
        if let Some((source, raw)) = raw_turn {
            hints.turn_key = Some(scoped_turn_key(credential_ref, source, &raw));
            hints.turn_source = source;
        }
        hints
    }

    /// The lineage of one recorded attempt. `attempt_ordinal` is the serve
    /// loop's zero-based upstream attempt.
    pub fn lineage(
        &self,
        request_id: &str,
        attempt_ordinal: usize,
        route: RouteReason,
        settlement: SettlementObservation,
    ) -> RequestLineage {
        RequestLineage {
            version: REQUEST_LINEAGE_VERSION,
            request_id: request_id.to_owned(),
            original_request_id: None,
            upstream_attempt: upstream_attempt_number(attempt_ordinal),
            turn_key: self.turn_key.clone(),
            turn_source: self.turn_source,
            correlation: self.correlation,
            native_retry: self.native_retry,
            request_class: self.request_class,
            agent_type: self.agent_type,
            compaction: self.compaction,
            context_compacted: self.context_compacted,
            client_origin: self.client_origin,
            cache_ttl: self.cache_ttl,
            route,
            settlement: settlement.status,
            settled_cost_micros: settlement.cost_micros,
            parked: settlement.parked,
            controls: None,
            operation_id: None,
            ingress: None,
        }
    }

    /// Settlement-free rendering for log lines.
    pub fn display(&self, attempt_ordinal: usize, route: RouteReason) -> LineageDisplay<'_> {
        LineageDisplay {
            hints: self,
            upstream_attempt: upstream_attempt_number(attempt_ordinal),
            route,
        }
    }
}

fn upstream_attempt_number(attempt_ordinal: usize) -> u16 {
    u16::try_from(attempt_ordinal.saturating_add(1)).unwrap_or(u16::MAX)
}

// ---------------------------------------------------------------------------
// Offline timeline resolution over bounded request-log rows.
// ---------------------------------------------------------------------------

/// How completely a timeline's lineage was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageCoverage {
    /// Every upstream attempt of every joined request was observed.
    Complete,
    /// Joined by turn, but some attempt numbers were never observed
    /// (restart, ring eviction, or an attempt that wrote no row).
    Partial,
    /// No explicit turn identity (or a predecessor row): per-request
    /// lineage only; cross-request joins are unknown, never inferred.
    Uncorrelated,
}

impl LineageCoverage {
    pub const fn is_partial(self) -> bool {
        !matches!(self, Self::Complete)
    }
}

/// Who owned a wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitOwner {
    /// The client waited before re-sending after a failure with no output.
    NativeBackoff,
    /// The request waited in the pool queue (`pool_wait_ms`).
    PoolParking,
    /// The request parked for account admission (`capacity_wait_ms`).
    AccountAdmission,
    /// The proxy's own retry timer (`retry_backoff_ms`).
    ProxyBackoff,
    /// The client continued after a failure that had already delivered
    /// output.
    PartialOutputContinuation,
    /// The gap's owner is not observable (client work, overlap, no row).
    Unknown,
}

/// Terminal status of a resolved turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnStatus {
    Completed,
    Failed,
    /// A paid liability is open or the final terminal is unknown.
    Unresolved,
}

/// The turn's paid liability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TurnLiability {
    /// No paid attempt.
    Included,
    /// Every paid attempt settled; the sum of their settlements.
    Settled { cost_micros: u64 },
    /// At least one paid attempt has no settled cost. `held_micros` is the
    /// sum of booked holds that remain the retained liability.
    Unresolved {
        open_attempts: u16,
        held_micros: u64,
    },
}

/// One observed attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservedAttempt {
    pub upstream_attempt: u16,
    pub account: String,
    pub requested_model: String,
    pub served_model: String,
    pub route: RouteReason,
    pub failure: Option<FailureKind>,
    pub effect: EffectEvidence,
    pub settlement: SettlementStatus,
    pub settled_cost_micros: Option<u64>,
    /// The usage-fact identity this attempt's liability belongs to
    /// ([`RequestLineage::settlement_identity`]); `None` when nothing is
    /// liable or the row has no lineage.
    pub settlement_identity: Option<String>,
}

/// Per-request waits from the request's latest timing snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct WaitBreakdown {
    pub pool_parking_ms: Option<u64>,
    pub account_admission_ms: Option<u64>,
    pub proxy_backoff_ms: Option<u64>,
}

/// One proxy request inside a turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestTimeline {
    /// Empty for a predecessor row without lineage.
    pub request_id: String,
    pub request_class: RequestClass,
    pub native_retry: Option<u8>,
    pub start_ms: u64,
    pub end_ms: u64,
    pub attempts: Vec<ObservedAttempt>,
    /// Attempt numbers below the highest observed one with no row.
    pub unobserved_attempts: u16,
    pub waits: WaitBreakdown,
    /// Owner and length of the gap since the previous request of the turn.
    pub gap_owner: Option<WaitOwner>,
    pub gap_ms: Option<u64>,
}

/// One logical turn (or one uncorrelated request).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TurnTimeline {
    pub turn_key: Option<String>,
    pub turn_source: TurnSource,
    pub correlation: CorrelationScope,
    pub coverage: LineageCoverage,
    pub status: TurnStatus,
    pub liability: TurnLiability,
    /// Requests that followed a failed request of the same turn.
    pub native_resends: u16,
    pub requests: Vec<RequestTimeline>,
}

/// Resolve bounded request-log rows into turn timelines. Rows join only on an
/// identical credential-scoped turn key, then on the proxy request id; a row
/// without either stays alone. Missing attempts, missing settlement and
/// missing correlation are reported as such, never filled in. Served
/// read-only, computed on read over the bounded recent-request ring, by the
/// guarded `GET /sessions?turns=1` and `GET /pools/:pool/sessions?turns=1`.
pub fn resolve_turns(rows: &[crate::state::RequestLog]) -> Vec<TurnTimeline> {
    use std::collections::BTreeMap;
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    enum Group<'a> {
        Turn(&'a str),
        Request(&'a str),
        Row(usize),
    }
    let mut groups: BTreeMap<Group<'_>, Vec<&crate::state::RequestLog>> = BTreeMap::new();
    for (index, row) in rows.iter().enumerate() {
        // A redelivery is an arrival audit, never a physical attempt.
        if row
            .lineage
            .as_ref()
            .is_some_and(|lineage| lineage.route == RouteReason::Redelivered)
        {
            continue;
        }
        let group = match row.lineage.as_ref() {
            Some(lineage) => match lineage.turn_key.as_deref() {
                Some(turn) => Group::Turn(turn),
                None if !lineage.request_id.is_empty() => Group::Request(&lineage.request_id),
                None => Group::Row(index),
            },
            None => Group::Row(index),
        };
        groups.entry(group).or_default().push(row);
    }
    let mut turns: Vec<TurnTimeline> = groups
        .into_iter()
        .map(|(group, rows)| resolve_turn(matches!(group, Group::Turn(_)), &rows))
        .collect();
    turns.sort_by_key(|turn| turn.requests.first().map_or(0, |request| request.start_ms));
    turns
}

fn resolve_turn(correlated: bool, rows: &[&crate::state::RequestLog]) -> TurnTimeline {
    use std::collections::BTreeMap;
    let mut by_request: BTreeMap<&str, Vec<&crate::state::RequestLog>> = BTreeMap::new();
    let mut orphans: Vec<&crate::state::RequestLog> = Vec::new();
    for row in rows {
        match row
            .lineage
            .as_ref()
            .map(|lineage| lineage.request_id.as_str())
        {
            Some(request_id) if !request_id.is_empty() => {
                by_request.entry(request_id).or_default().push(*row)
            }
            _ => orphans.push(*row),
        }
    }
    let mut requests: Vec<RequestTimeline> = by_request
        .into_values()
        .map(|rows| request_timeline(&rows))
        .chain(orphans.into_iter().map(|row| request_timeline(&[row])))
        .collect();
    requests.sort_by_key(|request| (request.start_ms, request.end_ms));

    let mut native_resends = 0u16;
    for index in 1..requests.len() {
        let (before, after) = requests.split_at_mut(index);
        let previous = &before[index - 1];
        let next = &mut after[0];
        let last = previous.attempts.last();
        let owner = match last {
            Some(attempt) if attempt.failure.is_some() => {
                native_resends = native_resends.saturating_add(1);
                if attempt.effect == EffectEvidence::OutputObserved {
                    WaitOwner::PartialOutputContinuation
                } else {
                    WaitOwner::NativeBackoff
                }
            }
            _ => WaitOwner::Unknown,
        };
        next.gap_owner = Some(if next.start_ms < previous.end_ms {
            WaitOwner::Unknown
        } else {
            owner
        });
        next.gap_ms = Some(next.start_ms.saturating_sub(previous.end_ms));
    }

    let (mut open, mut held, mut settled, mut paid) = (0u16, 0u64, 0u64, false);
    for request in &requests {
        for attempt in &request.attempts {
            match attempt.settlement {
                SettlementStatus::Included => {}
                SettlementStatus::Exact | SettlementStatus::Conservative => {
                    paid = true;
                    match attempt.settled_cost_micros {
                        Some(micros) => settled = settled.saturating_add(micros),
                        None => open = open.saturating_add(1),
                    }
                }
                SettlementStatus::Held => {
                    paid = true;
                    open = open.saturating_add(1);
                    held = held.saturating_add(attempt.settled_cost_micros.unwrap_or(0));
                }
                // A parked paid attempt is open in its own right: no later
                // attempt of the request settles its reservation.
                SettlementStatus::Unresolved | SettlementStatus::Unknown => {
                    paid = true;
                    open = open.saturating_add(1);
                }
            }
        }
    }
    let liability = if open > 0 {
        TurnLiability::Unresolved {
            open_attempts: open,
            held_micros: held,
        }
    } else if paid {
        TurnLiability::Settled {
            cost_micros: settled,
        }
    } else {
        TurnLiability::Included
    };
    let final_failure = requests
        .last()
        .and_then(|request| request.attempts.last())
        .map(|attempt| attempt.failure);
    let final_outcome_known = rows
        .iter()
        .max_by_key(|row| {
            (
                row.ts_ms,
                row.lineage.as_ref().map_or(0, |l| l.upstream_attempt),
            )
        })
        .is_some_and(|row| row.outcome.is_some());
    let status = match (&liability, final_failure) {
        (TurnLiability::Unresolved { .. }, _) => TurnStatus::Unresolved,
        _ if !final_outcome_known => TurnStatus::Unresolved,
        (_, Some(None)) => TurnStatus::Completed,
        (_, Some(Some(_))) => TurnStatus::Failed,
        (_, None) => TurnStatus::Unresolved,
    };
    let coverage = if !correlated {
        LineageCoverage::Uncorrelated
    } else if requests
        .iter()
        .any(|request| request.unobserved_attempts > 0 || request.request_id.is_empty())
    {
        LineageCoverage::Partial
    } else {
        LineageCoverage::Complete
    };
    let first = rows.iter().find_map(|row| row.lineage.as_ref());
    TurnTimeline {
        turn_key: first
            .filter(|_| correlated)
            .and_then(|lineage| lineage.turn_key.clone()),
        turn_source: first.map_or(TurnSource::None, |lineage| lineage.turn_source),
        correlation: first.map_or(CorrelationScope::Unknown, |lineage| lineage.correlation),
        coverage,
        status,
        liability,
        native_resends,
        requests,
    }
}

fn request_timeline(rows: &[&crate::state::RequestLog]) -> RequestTimeline {
    let mut rows = rows.to_vec();
    rows.sort_by_key(|row| {
        (
            row.lineage.as_ref().map_or(0, |l| l.upstream_attempt),
            row.ts_ms,
        )
    });
    let lineage = rows.iter().find_map(|row| row.lineage.as_ref());
    let start_ms = rows.iter().map(|row| row.ts_ms).min().unwrap_or(0);
    let end_ms = rows
        .iter()
        .map(|row| row.ts_ms.saturating_add(row.duration_ms))
        .max()
        .unwrap_or(start_ms);
    let attempts: Vec<ObservedAttempt> = rows
        .iter()
        .map(|row| {
            let lineage = row.lineage.as_ref();
            let settlement = match lineage.map(|l| l.settlement) {
                Some(SettlementStatus::Unknown) | None if row.paid => SettlementStatus::Unresolved,
                Some(SettlementStatus::Unknown) | None => SettlementStatus::Included,
                Some(status) => status,
            };
            ObservedAttempt {
                upstream_attempt: lineage.map_or(0, |l| l.upstream_attempt),
                account: row.account.clone(),
                requested_model: row.requested_model.clone(),
                served_model: row.model.clone(),
                route: lineage.map_or(RouteReason::Unknown, |l| l.route),
                failure: row.outcome.as_ref().and_then(|outcome| outcome.failure),
                effect: row
                    .outcome
                    .as_ref()
                    .map_or(EffectEvidence::Unknown, |outcome| outcome.effect),
                settlement,
                settled_cost_micros: lineage.and_then(|l| l.settled_cost_micros),
                settlement_identity: lineage.and_then(RequestLineage::settlement_identity),
            }
        })
        .collect();
    let highest = attempts
        .iter()
        .map(|attempt| attempt.upstream_attempt)
        .max()
        .unwrap_or(0);
    let mut observed: Vec<u16> = attempts
        .iter()
        .map(|attempt| attempt.upstream_attempt)
        .filter(|&attempt| attempt > 0)
        .collect();
    observed.sort_unstable();
    observed.dedup();
    let unobserved_attempts = if highest == 0 {
        0
    } else {
        highest.saturating_sub(u16::try_from(observed.len()).unwrap_or(u16::MAX))
    };
    let max_of = |pick: fn(&crate::request_timing::RequestTimings) -> Option<u64>| {
        rows.iter()
            .filter_map(|row| row.timings.as_ref().and_then(pick))
            .max()
    };
    RequestTimeline {
        request_id: lineage.map_or_else(String::new, |l| l.request_id.clone()),
        request_class: lineage.map_or(RequestClass::Unknown, |l| l.request_class),
        native_retry: lineage.and_then(|l| l.native_retry),
        start_ms,
        end_ms,
        attempts,
        unobserved_attempts,
        waits: WaitBreakdown {
            pool_parking_ms: max_of(|timings| timings.pool_wait_ms),
            account_admission_ms: max_of(|timings| timings.capacity_wait_ms),
            proxy_backoff_ms: max_of(|timings| timings.retry_backoff_ms),
        },
        gap_owner: None,
        gap_ms: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_rejection_does_not_invent_delivery_evidence() {
        let mut counters = OutcomeCounters::default();
        counters.record(&AttemptOutcome::http(429, true), None);
        assert_eq!(counters.semantic_absent, 1);
        assert_eq!(counters.usage_absent, 1);
        assert_eq!(counters.delivery_unknown, 1);
        assert_eq!(counters.delivery_interrupted, 0);
        assert_eq!(counters.delivery_cancelled, 0);
    }

    #[test]
    fn completion_delivery_and_usage_are_independent() {
        let mut usage = StreamUsage {
            clean_eof: true,
            consumer_cancelled: Some(false),
            ..Default::default()
        };
        assert_eq!(
            AttemptOutcome::body(
                true,
                SseSemanticTerminal::Absent,
                UsageCompleteness::Absent,
                &usage
            )
            .failure,
            Some(FailureKind::Incomplete)
        );
        assert_eq!(
            AttemptOutcome::body(
                true,
                SseSemanticTerminal::Completed,
                UsageCompleteness::Absent,
                &usage
            )
            .failure,
            None
        );
        usage.clean_eof = false;
        let post_terminal = AttemptOutcome::body(
            true,
            SseSemanticTerminal::Completed,
            UsageCompleteness::Definitive,
            &usage,
        );
        assert_eq!(post_terminal.failure, Some(FailureKind::Transport));
        assert_eq!(
            post_terminal.usage_completeness,
            UsageCompleteness::Definitive
        );
        assert_eq!(post_terminal.recovery, RecoveryAction::AwaitEvidence);
        usage.consumer_cancelled = Some(true);
        assert_eq!(
            AttemptOutcome::body(
                true,
                SseSemanticTerminal::Completed,
                UsageCompleteness::Definitive,
                &usage
            )
            .recovery,
            RecoveryAction::Cancelled
        );
    }

    /// BEY-7179: a replaced pre-content attempt is never a completion, never
    /// definitive usage, and a transport cut never claims the provider did
    /// nothing.
    #[test]
    fn a_replaced_pre_content_attempt_is_typed_and_never_final() {
        use crate::quota::ResponseFailureCode;
        let clean = StreamUsage {
            clean_eof: true,
            consumer_cancelled: Some(false),
            ..Default::default()
        };
        let overloaded = AttemptOutcome::replaced_before_content(
            SseSemanticTerminal::Failed(ResponseFailureCode::ServerIsOverloaded),
            &clean,
        );
        assert_eq!(overloaded.failure, Some(FailureKind::SemanticFailure));
        assert_eq!(overloaded.effect, EffectEvidence::RejectedBeforeOutput);
        assert_eq!(overloaded.recovery, RecoveryAction::Backoff);
        assert_eq!(overloaded.stage, FailureStage::UpstreamBody);
        assert!(!overloaded.usage_completeness.is_definitive());
        let cut_usage = StreamUsage {
            clean_eof: false,
            consumer_cancelled: Some(false),
            ..Default::default()
        };
        let cut = AttemptOutcome::replaced_before_content(SseSemanticTerminal::Absent, &cut_usage);
        assert_eq!(cut.failure, Some(FailureKind::Transport));
        assert_eq!(cut.effect, EffectEvidence::Unknown);
        assert_eq!(cut.usage_completeness, UsageCompleteness::StreamError);
        assert!(!cut.clean_eof);
    }

    #[test]
    fn http_rejections_do_not_prove_effect_safety() {
        for status in [0, 401, 403, 429, 500, 503, 529] {
            assert_eq!(
                AttemptOutcome::http(status, true).effect,
                EffectEvidence::Unknown
            );
            assert_eq!(
                AttemptOutcome::http(status, false).effect,
                EffectEvidence::NotDispatched
            );
        }
    }

    // -- WP-6 / WP-8 step 0 request lineage (BEY-7192, BEY-7213) -----------

    use crate::state::RequestLog;
    use axum::http::{HeaderMap, HeaderValue};

    const CRED_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CRED_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    fn completed() -> AttemptOutcome {
        AttemptOutcome::body(
            true,
            SseSemanticTerminal::Completed,
            UsageCompleteness::Definitive,
            &StreamUsage {
                clean_eof: true,
                consumer_cancelled: Some(false),
                delivered_output_observed: true,
                delivered_output: 12,
                ..Default::default()
            },
        )
    }

    /// A first-event provider failure: nothing reached the client.
    fn first_event_overload() -> AttemptOutcome {
        AttemptOutcome::body(
            true,
            SseSemanticTerminal::Failed(crate::quota::ResponseFailureCode::ServerIsOverloaded),
            UsageCompleteness::Absent,
            &StreamUsage {
                clean_eof: true,
                consumer_cancelled: Some(false),
                ..Default::default()
            },
        )
    }

    /// A connection reset after `delivered` output tokens reached the client.
    fn reset_after(delivered: u64) -> AttemptOutcome {
        AttemptOutcome::body(
            true,
            SseSemanticTerminal::Absent,
            UsageCompleteness::Partial,
            &StreamUsage {
                clean_eof: false,
                consumer_cancelled: Some(false),
                delivered_output_observed: delivered > 0,
                delivered_output: delivered,
                ..Default::default()
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn row(
        hints: &ClientHints,
        request_id: &str,
        attempt: u16,
        ts_ms: u64,
        duration_ms: u64,
        account: &str,
        paid: bool,
        outcome: AttemptOutcome,
        route: RouteReason,
        settlement: SettlementObservation,
    ) -> RequestLog {
        RequestLog {
            ts_ms,
            duration_ms,
            account: account.into(),
            model: "claude-opus-5-5".into(),
            requested_model: "claude-opus-5-5".into(),
            status: 200,
            paid,
            outcome: Some(outcome),
            lineage: Some(hints.lineage(
                request_id,
                usize::from(attempt.saturating_sub(1)),
                route,
                settlement,
            )),
            ..Default::default()
        }
    }

    fn included() -> SettlementObservation {
        SettlementObservation::observe(false, None)
    }

    fn held(micros: u64) -> SettlementObservation {
        SettlementObservation {
            status: SettlementStatus::Held,
            cost_micros: Some(micros),
            parked: false,
        }
    }

    fn exact(micros: u64) -> SettlementObservation {
        SettlementObservation {
            status: SettlementStatus::Exact,
            cost_micros: Some(micros),
            parked: false,
        }
    }

    fn claude_turn(credential: Option<&str>, prompt_id: &str) -> ClientHints {
        ClientHints::from_ingress(
            false,
            &headers(&[
                ("x-claude-code-request-class", "main"),
                ("x-claude-code-prompt-id", prompt_id),
                ("x-app", "cli"),
            ]),
            None,
            credential,
        )
    }

    /// Fixtures use the values Claude Code 2.1.310 actually sends
    /// (SOURCE-OBSERVED in the recovered client: request classes `Jti`,
    /// agent types from `Zti`, compaction kinds from `g7e`).
    #[test]
    fn claude_hints_are_bounded_labels_and_never_raw_identifiers() {
        let body = serde_json::json!({
            "system": [{"type": "text", "text": "SYSTEM-SECRET", "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": [{"type": "text", "text": "PROMPT-SECRET"}]}],
        });
        let hints = ClientHints::from_ingress(
            false,
            &headers(&[
                ("x-claude-code-request-class", "main"),
                ("x-claude-code-prompt-id", "prompt-raw-7f3e"),
                (
                    "x-claude-code-prev-tool-durations",
                    "Bash:1200,SecretTool:7",
                ),
                ("x-claude-code-agent-type", "custom"),
                ("x-claude-code-context-compacted", "auto"),
                ("x-stainless-retry-count", "2"),
                ("x-app", "cli-bg"),
            ]),
            Some(&body),
            Some(CRED_A),
        );
        let lineage = hints.lineage("req-1", 0, RouteReason::StickyHit, included());
        assert_eq!(lineage.version, REQUEST_LINEAGE_VERSION);
        assert_eq!(lineage.upstream_attempt, 1);
        assert_eq!(lineage.request_class, RequestClass::Main);
        assert_eq!(lineage.agent_type, AgentType::Custom);
        assert_eq!(lineage.client_origin, ClientOrigin::ClaudeBackground);
        assert_eq!(lineage.cache_ttl, CacheTtlClass::FiveMinutes);
        assert_eq!(lineage.native_retry, Some(2));
        assert_eq!(lineage.context_compacted, Some(CompactionTrigger::Auto));
        assert_eq!(lineage.compaction, None);
        assert_eq!(lineage.turn_source, TurnSource::ClaudePromptId);
        assert_eq!(lineage.correlation, CorrelationScope::Credential);
        let turn = lineage.turn_key.as_deref().expect("explicit prompt id");
        assert_eq!(turn.len(), TURN_KEY_HEX_LEN);
        assert!(turn.bytes().all(|b| b.is_ascii_hexdigit()));
        let wire = serde_json::to_string(&lineage).unwrap();
        for forbidden in [
            "prompt-raw-7f3e",
            "Bash",
            "SecretTool",
            "SYSTEM-SECRET",
            "PROMPT-SECRET",
            CRED_A,
        ] {
            assert!(!wire.contains(forbidden), "{forbidden} leaked into {wire}");
        }
        // Additive: a predecessor row and an older lineage both decode.
        let old: RequestLineage = serde_json::from_str("{}").unwrap();
        assert_eq!(old.settlement, SettlementStatus::Unknown);
        let newer: RequestLineage =
            serde_json::from_str(r#"{"request_class":"from_a_newer_build","route":"x"}"#).unwrap();
        assert_eq!(newer.request_class, RequestClass::Unknown);
        assert_eq!(newer.route, RouteReason::Unknown);

        // Compaction headers override the class; unrecognised values are other.
        let compaction = ClientHints::from_ingress(
            false,
            &headers(&[
                ("x-claude-code-request-class", "main"),
                ("x-claude-code-compaction", "auto"),
            ]),
            None,
            None,
        )
        .lineage("req-2", 0, RouteReason::Strategy, included());
        assert_eq!(compaction.request_class, RequestClass::Compaction);
        assert_eq!(compaction.compaction, Some(CompactionTrigger::Auto));
        assert_eq!(compaction.correlation, CorrelationScope::Anonymous);
        assert_eq!(compaction.cache_ttl, CacheTtlClass::Unknown);
        assert_eq!(compaction.agent_type, AgentType::Unknown);

        let claude = |pairs: &[(&'static str, &str)]| {
            ClientHints::from_ingress(false, &headers(pairs), None, None).lineage(
                "req-3",
                0,
                RouteReason::Strategy,
                included(),
            )
        };
        // Every request class 2.1.310 sends is its own label.
        for (wire, class) in [
            ("main", RequestClass::Main),
            ("subagent", RequestClass::Subagent),
            ("workflow", RequestClass::Workflow),
            ("compaction", RequestClass::Compaction),
            ("auxiliary", RequestClass::Auxiliary),
            ("side_reply", RequestClass::SideReply),
        ] {
            assert_eq!(
                claude(&[("x-claude-code-request-class", wire)]).request_class,
                class,
                "{wire}"
            );
        }
        // Spellings the client never sends are `other`, not a guess.
        for wire in ["main_thread", "agent", "compact", "Main", "brand-new-class"] {
            assert_eq!(
                claude(&[("x-claude-code-request-class", wire)]).request_class,
                RequestClass::Other,
                "{wire}"
            );
        }
        // A reactive compaction request is a compaction; the announced kind
        // of a preceding compaction is a bounded label, never a boolean.
        let reactive = claude(&[
            ("x-claude-code-request-class", "compaction"),
            ("x-claude-code-compaction", "reactive"),
            ("x-claude-code-context-compacted", "manual"),
        ]);
        assert_eq!(reactive.request_class, RequestClass::Compaction);
        assert_eq!(reactive.compaction, Some(CompactionTrigger::Reactive));
        assert_eq!(reactive.context_compacted, Some(CompactionTrigger::Manual));
        for (wire, kind) in [
            ("auto", CompactionTrigger::Auto),
            ("manual", CompactionTrigger::Manual),
            ("reactive", CompactionTrigger::Reactive),
            ("true", CompactionTrigger::Other),
        ] {
            assert_eq!(
                claude(&[("x-claude-code-context-compacted", wire)]).context_compacted,
                Some(kind),
                "{wire}"
            );
        }
        // Agent types: teammate, custom and the known built-ins are labels;
        // any other built-in name is `other` and never stored raw.
        for (wire, agent) in [
            ("teammate", AgentType::Teammate),
            ("custom", AgentType::Custom),
            ("general-purpose", AgentType::GeneralPurpose),
            ("Explore", AgentType::Explore),
            ("Plan", AgentType::Plan),
            ("statusline-setup", AgentType::StatuslineSetup),
            ("claude-code-guide", AgentType::ClaudeCodeGuide),
            ("fork", AgentType::Fork),
            ("workflow-subagent", AgentType::WorkflowSubagent),
            ("worker", AgentType::Worker),
        ] {
            assert_eq!(
                claude(&[("x-claude-code-agent-type", wire)]).agent_type,
                agent,
                "{wire}"
            );
        }
        let unlisted = claude(&[("x-claude-code-agent-type", "comment-thread-analyst")]);
        assert_eq!(unlisted.agent_type, AgentType::Other);
        let wire = serde_json::to_string(&unlisted).unwrap();
        assert!(!wire.contains("comment-thread-analyst"), "{wire}");
        assert_eq!(ClientHints::default().request_class, RequestClass::Unknown);
    }

    #[test]
    fn codex_hints_follow_the_fixed_precedence_and_drop_metadata() {
        let metadata = r#"{"installation_id":"inst-secret","session_id":"s-1","thread_id":"t-1","turn_id":"turn-raw-9","window_id":"w-1","request_kind":"turn","thread_source":"thread_title","workspaces":{"/home/me/secret-repo":{"latest_git_commit_hash":"deadbeef"}}}"#;
        let title = ClientHints::from_ingress(
            true,
            &headers(&[
                ("x-codex-turn-metadata", metadata),
                ("originator", "codex_cli_rs"),
            ]),
            Some(&serde_json::json!({"model": "gpt-6-sol", "input": []})),
            Some(CRED_A),
        )
        .lineage("req-c", 1, RouteReason::Rotation, included());
        assert_eq!(title.request_class, RequestClass::Title);
        assert_eq!(title.client_origin, ClientOrigin::CodexCli);
        assert_eq!(title.cache_ttl, CacheTtlClass::None);
        assert_eq!(title.turn_source, TurnSource::CodexTurnMetadata);
        assert_eq!(title.upstream_attempt, 2);
        let wire = serde_json::to_string(&title).unwrap();
        for forbidden in [
            "inst-secret",
            "turn-raw-9",
            "secret-repo",
            "deadbeef",
            "t-1",
        ] {
            assert!(!wire.contains(forbidden), "{forbidden} leaked into {wire}");
        }

        let class = |pairs: &[(&'static str, &str)]| {
            ClientHints::from_ingress(true, &headers(pairs), None, None).request_class
        };
        // Guardian, then x-openai-subagent, then turn metadata.
        assert_eq!(
            class(&[
                ("x-codex-guardian", "1"),
                ("x-openai-subagent", "review"),
                ("x-codex-turn-metadata", r#"{"request_kind":"compaction"}"#),
            ]),
            RequestClass::Guardian
        );
        assert_eq!(
            class(&[
                ("x-openai-subagent", "review"),
                ("x-codex-turn-metadata", r#"{"request_kind":"compaction"}"#),
            ]),
            RequestClass::Review
        );
        assert_eq!(
            class(&[("x-openai-subagent", "compact")]),
            RequestClass::Compaction
        );
        assert_eq!(
            class(&[("x-openai-subagent", "memory_consolidation")]),
            RequestClass::Memory
        );
        assert_eq!(
            class(&[("x-openai-subagent", "collab_spawn")]),
            RequestClass::Subagent
        );
        assert_eq!(
            class(&[("x-codex-turn-metadata", r#"{"request_kind":"compaction"}"#)]),
            RequestClass::Compaction
        );
        assert_eq!(
            class(&[(
                "x-codex-turn-metadata",
                r#"{"request_kind":"turn","thread_source":"system"}"#
            )]),
            RequestClass::Recap
        );
        assert_eq!(
            class(&[(
                "x-codex-turn-metadata",
                r#"{"request_kind":"turn","thread_source":"user"}"#
            )]),
            RequestClass::Main
        );
        assert_eq!(
            class(&[("x-codex-turn-metadata", r#"{"request_kind":"memory"}"#)]),
            RequestClass::Memory
        );
        assert_eq!(
            class(&[("x-codex-turn-metadata", "not json")]),
            RequestClass::Other
        );
        assert_eq!(class(&[("session-id", "s-1")]), RequestClass::Unknown);

        // Oversized metadata is never parsed: no class guess, no turn key.
        let oversized = format!(
            r#"{{"turn_id":"turn-x","request_kind":"turn","pad":"{}"}}"#,
            "p".repeat(CODEX_TURN_METADATA_MAX_BYTES)
        );
        let hints = ClientHints::from_ingress(
            true,
            &headers(&[("x-codex-turn-metadata", oversized.as_str())]),
            None,
            Some(CRED_A),
        );
        let lineage = hints.lineage("req-o", 0, RouteReason::Strategy, included());
        assert_eq!(lineage.request_class, RequestClass::Other);
        assert_eq!(lineage.turn_key, None);
        assert_eq!(lineage.turn_source, TurnSource::None);
    }

    #[test]
    fn declared_cache_ttl_classes() {
        let ttl = |value: serde_json::Value| declared_cache_ttl(Some(&value));
        assert_eq!(declared_cache_ttl(None), CacheTtlClass::Unknown);
        assert_eq!(
            ttl(serde_json::json!({"messages": [{"role": "user", "content": "hi"}]})),
            CacheTtlClass::None
        );
        assert_eq!(
            ttl(
                serde_json::json!({"tools": [{"name": "t", "cache_control": {"type": "ephemeral", "ttl": "5m"}}]})
            ),
            CacheTtlClass::FiveMinutes
        );
        assert_eq!(
            ttl(
                serde_json::json!({"system": [{"type": "text", "text": "s", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]})
            ),
            CacheTtlClass::OneHour
        );
        assert_eq!(
            ttl(serde_json::json!({
                "system": [{"type": "text", "text": "s", "cache_control": {"type": "ephemeral", "ttl": "1h"}}],
                "messages": [{"role": "user", "content": [{"type": "text", "text": "u", "cache_control": {"type": "ephemeral"}}]}],
            })),
            CacheTtlClass::Mixed
        );
        assert_eq!(
            ttl(
                serde_json::json!({"cache_control": {"type": "ephemeral", "ttl": "1h"}, "messages": []})
            ),
            CacheTtlClass::OneHour
        );
        // Wire spellings are the bounded enum, not free text.
        assert_eq!(
            serde_json::to_value(CacheTtlClass::FiveMinutes).unwrap(),
            serde_json::json!("5m")
        );
        assert_eq!(
            serde_json::to_value(CacheTtlClass::OneHour).unwrap(),
            serde_json::json!("1h")
        );
    }

    #[test]
    fn route_reason_precedence() {
        let base = RouteFacts {
            account: "a",
            binding: None,
            pinned: None,
            rotated: false,
            paid: false,
            paid_preferred: false,
            model_fallback: false,
            forced: false,
        };
        assert_eq!(base.reason(), RouteReason::Strategy);
        assert_eq!(
            RouteFacts {
                binding: Some("a"),
                ..base
            }
            .reason(),
            RouteReason::StickyHit
        );
        assert_eq!(
            RouteFacts {
                binding: Some("b"),
                ..base
            }
            .reason(),
            RouteReason::StickyYield
        );
        assert_eq!(
            RouteFacts {
                binding: Some("a"),
                rotated: true,
                ..base
            }
            .reason(),
            RouteReason::Rotation
        );
        assert_eq!(
            RouteFacts {
                pinned: Some("a"),
                binding: Some("b"),
                ..base
            }
            .reason(),
            RouteReason::Pinned
        );
        assert_eq!(
            RouteFacts {
                model_fallback: true,
                rotated: true,
                ..base
            }
            .reason(),
            RouteReason::Fallback
        );
        assert_eq!(
            RouteFacts { paid: true, ..base }.reason(),
            RouteReason::Spill
        );
        assert_eq!(
            RouteFacts {
                paid: true,
                paid_preferred: true,
                ..base
            }
            .reason(),
            RouteReason::Overflow
        );
        assert_eq!(
            RouteFacts {
                forced: true,
                paid: true,
                ..base
            }
            .reason(),
            RouteReason::Forced
        );
    }

    /// Acceptance: one client turn with a proxy rotation, a reset after
    /// partial output and a native re-send resolves to its observed attempts
    /// and liabilities.
    #[test]
    fn client_turn_with_retries_and_a_reset_resolves_to_its_observed_attempts() {
        let turn = claude_turn(Some(CRED_A), "prompt-1");
        let rows = vec![
            // Request 1, attempt 1: first-event overload on the bound account.
            row(
                &turn,
                "req-1",
                1,
                1_000,
                400,
                "sub-a",
                false,
                first_event_overload(),
                RouteReason::StickyHit,
                included(),
            ),
            // Request 1, attempt 2: paid spill, reset after partial output.
            row(
                &turn,
                "req-1",
                2,
                1_000,
                3_000,
                "api-paid",
                true,
                reset_after(5),
                RouteReason::Spill,
                held(2_500_000),
            ),
            // The client's native re-send of the same turn completes.
            row(
                &turn,
                "req-2",
                1,
                6_000,
                900,
                "sub-a",
                false,
                completed(),
                RouteReason::StickyHit,
                included(),
            ),
        ];
        let turns = resolve_turns(&rows);
        assert_eq!(turns.len(), 1, "{turns:#?}");
        let timeline = &turns[0];
        assert_eq!(timeline.coverage, LineageCoverage::Complete);
        assert_eq!(timeline.turn_source, TurnSource::ClaudePromptId);
        assert_eq!(timeline.requests.len(), 2);
        let first = &timeline.requests[0];
        assert_eq!(first.request_id, "req-1");
        assert_eq!(first.request_class, RequestClass::Main);
        assert_eq!(
            first
                .attempts
                .iter()
                .map(|attempt| (attempt.upstream_attempt, attempt.route, attempt.failure))
                .collect::<Vec<_>>(),
            vec![
                (
                    1,
                    RouteReason::StickyHit,
                    Some(FailureKind::SemanticFailure)
                ),
                (2, RouteReason::Spill, Some(FailureKind::Transport)),
            ]
        );
        assert_eq!(first.unobserved_attempts, 0);
        let second = &timeline.requests[1];
        assert_eq!(timeline.native_resends, 1);
        assert_eq!(
            second.gap_owner,
            Some(WaitOwner::PartialOutputContinuation),
            "the reset had already delivered output"
        );
        assert_eq!(second.gap_ms, Some(2_000));
        // The paid attempt's hold stays the liability; the turn is not a
        // success even though its last request completed.
        assert_eq!(
            timeline.liability,
            TurnLiability::Unresolved {
                open_attempts: 1,
                held_micros: 2_500_000
            }
        );
        assert_eq!(timeline.status, TurnStatus::Unresolved);

        // The same turn whose reset delivered nothing is native backoff.
        let mut quiet = rows.clone();
        quiet[1].outcome = Some(reset_after(0));
        quiet[1].paid = false;
        quiet[1].lineage = Some(turn.lineage("req-1", 1, RouteReason::Rotation, included()));
        let turns = resolve_turns(&quiet);
        assert_eq!(
            turns[0].requests[1].gap_owner,
            Some(WaitOwner::NativeBackoff)
        );
        assert_eq!(turns[0].liability, TurnLiability::Included);
        assert_eq!(turns[0].status, TurnStatus::Completed);
    }

    /// Acceptance: a restart without correlation reports partial lineage
    /// while the open holds are retained.
    #[test]
    fn restart_without_correlation_reports_partial_lineage_and_retains_holds() {
        let turn = claude_turn(Some(CRED_A), "prompt-before-restart");
        // Attempt 1 was lost with the previous process; attempt 2 is held.
        let survivor = row(
            &turn,
            "req-r",
            2,
            10_000,
            500,
            "api-paid",
            true,
            reset_after(0),
            RouteReason::Spill,
            held(1_000_000),
        );
        // After the restart the client sends no turn identity.
        let uncorrelated = ClientHints::from_ingress(false, &HeaderMap::new(), None, Some(CRED_A));
        let after = row(
            &uncorrelated,
            "req-s",
            1,
            20_000,
            500,
            "sub-a",
            false,
            completed(),
            RouteReason::Strategy,
            included(),
        );
        // A predecessor paid row carries no lineage at all.
        let predecessor = RequestLog {
            ts_ms: 30_000,
            account: "api-paid".into(),
            status: 200,
            paid: true,
            ..Default::default()
        };
        let turns = resolve_turns(&[survivor, after, predecessor]);
        assert_eq!(turns.len(), 3, "{turns:#?}");
        assert!(turns.iter().all(|turn| turn.coverage.is_partial()));

        let restarted = &turns[0];
        assert_eq!(restarted.coverage, LineageCoverage::Partial);
        assert_eq!(restarted.requests[0].unobserved_attempts, 1);
        assert_eq!(
            restarted.liability,
            TurnLiability::Unresolved {
                open_attempts: 1,
                held_micros: 1_000_000
            }
        );
        assert_eq!(restarted.status, TurnStatus::Unresolved);

        let fresh = &turns[1];
        assert_eq!(fresh.coverage, LineageCoverage::Uncorrelated);
        assert_eq!(fresh.turn_key, None);
        assert_eq!(fresh.native_resends, 0, "no join, so no inferred re-send");
        assert_eq!(fresh.status, TurnStatus::Completed);

        let old = &turns[2];
        assert_eq!(old.coverage, LineageCoverage::Uncorrelated);
        assert_eq!(
            old.requests[0].attempts[0].settlement,
            SettlementStatus::Unresolved
        );
        assert_eq!(old.status, TurnStatus::Unresolved);
    }

    /// Acceptance: the same raw turn id from two credentials never joins.
    #[test]
    fn cross_user_turn_ids_cannot_join() {
        let alice = claude_turn(Some(CRED_A), "shared-raw-id");
        let bob = claude_turn(Some(CRED_B), "shared-raw-id");
        let anonymous = claude_turn(None, "shared-raw-id");
        let keys = [&alice, &bob, &anonymous].map(|hints| {
            hints
                .lineage("r", 0, RouteReason::Strategy, included())
                .turn_key
        });
        assert!(keys.iter().all(Option::is_some));
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[0], keys[2]);
        assert_ne!(keys[1], keys[2]);
        assert_eq!(
            keys[0],
            claude_turn(Some(CRED_A), "shared-raw-id")
                .lineage("r2", 0, RouteReason::Strategy, included())
                .turn_key,
            "the same caller's turn joins across requests"
        );
        let rows = [
            row(
                &alice,
                "req-a",
                1,
                1,
                1,
                "sub-a",
                false,
                first_event_overload(),
                RouteReason::Strategy,
                included(),
            ),
            row(
                &bob,
                "req-b",
                1,
                2,
                1,
                "sub-b",
                false,
                completed(),
                RouteReason::Strategy,
                included(),
            ),
        ];
        let turns = resolve_turns(&rows);
        assert_eq!(turns.len(), 2);
        for turn in &turns {
            assert_eq!(turn.requests.len(), 1);
            assert_eq!(turn.native_resends, 0);
            assert_eq!(turn.correlation, CorrelationScope::Credential);
        }
    }

    /// Acceptance: dropping the settlement terminal yields unresolved, never
    /// success and never a zero cost.
    #[test]
    fn dropped_settlement_terminal_is_unresolved_not_success_or_zero_cost() {
        let dropped = SettlementObservation::observe(true, None);
        assert_eq!(dropped.status, SettlementStatus::Unresolved);
        assert_eq!(dropped.cost_micros, None);
        assert_eq!(included().status, SettlementStatus::Included);

        let turn = claude_turn(Some(CRED_A), "prompt-paid");
        let mut rows = vec![row(
            &turn,
            "req-p",
            1,
            1,
            10,
            "api-paid",
            true,
            completed(),
            RouteReason::Overflow,
            dropped,
        )];
        let resolved = resolve_turns(&rows);
        assert_eq!(resolved[0].status, TurnStatus::Unresolved);
        assert_eq!(
            resolved[0].liability,
            TurnLiability::Unresolved {
                open_attempts: 1,
                held_micros: 0
            }
        );
        assert_ne!(
            resolved[0].liability,
            TurnLiability::Settled { cost_micros: 0 }
        );

        // A paid row whose lineage settlement is unknown is also open.
        rows[0].lineage.as_mut().unwrap().settlement = SettlementStatus::Unknown;
        assert_eq!(resolve_turns(&rows)[0].status, TurnStatus::Unresolved);

        // A parked paid attempt is an open liability under its own attempt
        // identity. The serve loop carries no reservation across the retry,
        // so a later settled terminal of the same request never closes it.
        let parked = row(
            &turn,
            "req-q",
            1,
            100,
            10,
            "api-paid",
            true,
            first_event_overload(),
            RouteReason::Overflow,
            SettlementObservation::parked(true),
        );
        let parked_lineage = parked.lineage.as_ref().unwrap();
        assert_eq!(parked_lineage.settlement, SettlementStatus::Unresolved);
        assert!(parked_lineage.parked);
        assert_eq!(
            parked_lineage.settlement_identity().as_deref(),
            Some("req-q/a0")
        );
        assert_eq!(
            resolve_turns(std::slice::from_ref(&parked))[0].status,
            TurnStatus::Unresolved
        );
        let terminal = row(
            &turn,
            "req-q",
            2,
            100,
            50,
            "api-paid",
            true,
            completed(),
            RouteReason::Overflow,
            exact(42),
        );
        assert_eq!(
            terminal
                .lineage
                .as_ref()
                .unwrap()
                .settlement_identity()
                .as_deref(),
            Some("req-q")
        );
        let open = resolve_turns(&[parked.clone(), terminal.clone()]);
        assert_eq!(open[0].requests.len(), 1);
        assert_eq!(open[0].requests[0].attempts.len(), 2);
        assert_eq!(
            open[0].liability,
            TurnLiability::Unresolved {
                open_attempts: 1,
                held_micros: 0
            }
        );
        assert_ne!(
            open[0].liability,
            TurnLiability::Settled { cost_micros: 42 }
        );
        assert_eq!(open[0].status, TurnStatus::Unresolved);
        assert_eq!(
            open[0].requests[0].attempts[0]
                .settlement_identity
                .as_deref(),
            Some("req-q/a0"),
            "the open liability names its own attempt"
        );

        // An included parked attempt (a subscription stream) owes nothing:
        // the request's settled terminal is the whole liability.
        let mut included_park = parked;
        included_park.paid = false;
        included_park.account = "sub-a".into();
        included_park.lineage = Some(turn.lineage(
            "req-q",
            0,
            RouteReason::Strategy,
            SettlementObservation::parked(false),
        ));
        assert_eq!(
            included_park
                .lineage
                .as_ref()
                .unwrap()
                .settlement_identity(),
            None
        );
        let settled = resolve_turns(&[included_park, terminal]);
        assert_eq!(
            settled[0].liability,
            TurnLiability::Settled { cost_micros: 42 }
        );
        assert_eq!(settled[0].status, TurnStatus::Completed);
    }

    /// The production lines of `src/proxy.rs` that may name the lineage seam,
    /// with their exact multiplicity. The hints and route facts are copied
    /// into `TapMeta` after selection and read only to build the request-log
    /// lineage and the outcome log line; the turn resolver is read only by the
    /// guarded sessions projection.
    const PROXY_LINEAGE_LINES: &[(&str, usize)] = &[
        ("hints: crate::inference_outcome::ClientHints,", 1),
        (
            "let hints = crate::inference_outcome::ClientHints::from_ingress(",
            1,
        ),
        ("hints,", 3),
        (
            "let route_soft_key = soft_keys.first().map(String::as_str);",
            1,
        ),
        (
            "let (route_sticky, route_pinned) = s.state.sticky_and_pinned(route_soft_key);",
            1,
        ),
        (
            "let route_binding = affinity_account.clone().or(route_sticky);",
            1,
        ),
        (
            "let (route_binding, route_pinned) = s.state.sticky_and_pinned(fp_ref);",
            1,
        ),
        ("let route_forced = forced_account.is_some();", 2),
        ("hints: hints.clone(),", 2),
        ("route_reason: crate::inference_outcome::RouteFacts {", 2),
        ("binding: route_binding.as_deref(),", 2),
        ("pinned: route_pinned.as_deref(),", 2),
        ("forced: route_forced,", 2),
        ("pub hints: crate::inference_outcome::ClientHints,", 1),
        (
            "pub route_reason: crate::inference_outcome::RouteReason,",
            1,
        ),
        (
            "settlement: crate::inference_outcome::SettlementObservation,",
            1,
        ),
        (") -> crate::inference_outcome::RequestLineage {", 1),
        ("self.hints.lineage(", 1),
        ("self.route_reason,", 1),
        (
            "fn lineage_display(&self) -> crate::inference_outcome::LineageDisplay<'_> {",
            1,
        ),
        ("self.hints.display(self.retries, self.route_reason)", 1),
        (
            "lineage = %meta.lineage_display(), \"request outcome\");",
            1,
        ),
        ("lineage = %meta.lineage_display(),", 2),
        (
            "crate::inference_outcome::SettlementObservation::observe(meta.paid, settlement)",
            1,
        ),
        (
            "crate::inference_outcome::SettlementObservation::parked(meta.paid)",
            1,
        ),
        ("lineage: Some(meta.lineage(settlement)),", 1),
        ("log.lineage = Some(meta.lineage(", 1),
        // The native route (BEY-7522 wave 1 PR 3): the completion record
        // stamps the controls receipt and the call's ingress identity (L24
        // A02) on the row's lineage. It writes attribution and feeds no
        // decision. A refused native request's row is built in
        // `native_inference.rs` (`refused_row`), not on the serve path.
        ("if let Some(lineage) = log.lineage.as_mut() {", 1),
        (
            "crate::inference_outcome::SettlementObservation::observe(",
            1,
        ),
        (
            "let lineage_settlement = crate::inference_outcome::SettlementObservation::observe(",
            1,
        ),
        ("lineage: Some(meta.lineage(lineage_settlement)),", 1),
        (
            "body[\"turns\"] = json!(crate::inference_outcome::resolve_turns(&logs));",
            1,
        ),
    ];

    const LINEAGE_TOKENS: &[&str] = &[
        "ClientHints",
        "RequestLineage",
        "RouteFacts",
        "RouteReason",
        "RequestClass",
        "CacheTtlClass",
        "ClientOrigin",
        "TurnSource",
        "SettlementObservation",
        "LineageDisplay",
        "resolve_turns",
        "meta.lineage",
        "log.lineage",
        "lineage_display",
        "lineage_settlement",
        "route_reason",
        "route_binding",
        "route_pinned",
        "route_forced",
        "route_sticky",
        "route_soft_key",
        "sticky_and_pinned",
    ];

    fn names_lineage(line: &str) -> bool {
        let word = |token: &str| {
            line.match_indices(token).any(|(at, _)| {
                let before = line[..at].chars().next_back();
                let after = line[at + token.len()..].chars().next();
                !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        };
        LINEAGE_TOKENS.iter().any(|token| line.contains(token)) || word("hints")
    }

    /// The attribution-only contract over one proxy source text.
    fn proxy_reads_lineage_only_for_logging(source: &str) -> Result<(), String> {
        let production = source
            .split_once("#[cfg(test)]\nmod tests {")
            .map_or(source, |(production, _)| production);
        let mut seen: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for line in production.lines().map(str::trim) {
            if !line.starts_with("//") && names_lineage(line) {
                *seen.entry(line).or_default() += 1;
            }
        }
        let expected: std::collections::BTreeMap<&str, usize> =
            PROXY_LINEAGE_LINES.iter().copied().collect();
        if seen == expected {
            Ok(())
        } else {
            Err(format!(
                "serve-path lineage reads changed; hints are attribution only.\nseen: {seen:#?}\nexpected: {expected:#?}"
            ))
        }
    }

    /// Invariant (§5, WP-8 step 0): request class, hints, cache TTL class,
    /// route reason and settlement lineage are attribution only. They never
    /// feed admission, fairness keys, routing, spill, holds, pricing,
    /// settlement or the classifier gate. The serve path names them only on
    /// the pinned lines above; the routing, admission, pricing, forwarding and
    /// entitlement modules never name them.
    #[test]
    fn diagnostics_fields_are_attribution_only() {
        let proxy = include_str!("proxy.rs");
        proxy_reads_lineage_only_for_logging(proxy).unwrap();

        // Prove the detector: each sabotage is a hint-driven decision.
        for (needle, sabotage) in [
            (
                "            let fp_ref = fp.as_deref();\n",
                "            let fp_ref = fp.as_deref();\n            let fp_ref = if hints == Default::default() { fp_ref } else { None };\n",
            ),
            (
                "    let fairness_key = request_fairness_key(trace_id.as_deref(), &headers);\n",
                "    let fairness_key = request_fairness_key(trace_id.as_deref(), &headers);\n    let fairness_key = fairness_key.filter(|_| crate::inference_outcome::RequestClass::Main == crate::inference_outcome::RequestClass::Main);\n",
            ),
            (
                "                    hints: hints.clone(),\n",
                "                    hints: hints.clone(),\n                    paid_hint: route_binding.is_some(),\n",
            ),
            (
                "        self.hints.display(self.retries, self.route_reason)\n",
                "        let _admit = self.route_reason == Default::default();\n        self.hints.display(self.retries, self.route_reason)\n",
            ),
        ] {
            assert!(proxy.contains(needle), "sabotage anchor moved: {needle}");
            let sabotaged = proxy.replacen(needle, sabotage, 1);
            assert!(
                proxy_reads_lineage_only_for_logging(&sabotaged).is_err(),
                "the detector missed: {sabotage}"
            );
        }

        for (path, source) in [
            ("src/router.rs", include_str!("router.rs")),
            ("src/pressure.rs", include_str!("pressure.rs")),
            ("src/forwarder.rs", include_str!("forwarder.rs")),
            ("src/quota.rs", include_str!("quota.rs")),
            ("src/pricing.rs", include_str!("pricing.rs")),
            // The rate-free half of the donor's pricing.rs moved to
            // `hv-contracts::money` (HVT-EDGE-03); it stays under this scan.
            (
                "hv-contracts/src/money.rs",
                include_str!("../../hv-contracts/src/money.rs"),
            ),
            ("src/codex_retry.rs", include_str!("codex_retry.rs")),
            (
                "src/codex_entitlement.rs",
                include_str!("codex_entitlement.rs"),
            ),
        ] {
            // `hv-inference::admission` (the AIMD limiter, formerly `throttle-core`) is a dependency of this
            // crate, so it cannot name these types at all.
            let offending: Vec<&str> = source
                .lines()
                .filter(|line| names_lineage(line) && !line.trim_start().starts_with("//"))
                .collect();
            assert!(
                offending.is_empty(),
                "{path} names the lineage seam: {offending:?}"
            );
        }
        let state: Vec<&str> = include_str!("state.rs")
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//") && names_lineage(line))
            .collect();
        assert_eq!(
            state,
            [
                "pub lineage: Option<crate::inference_outcome::RequestLineage>,",
                "pub fn sticky_and_pinned(&self, fingerprint: Option<&str>) -> (Option<String>, Option<String>) {",
            ],
            "the state store only carries the lineage and serves the one-lock \
             attribution read; it never reads the lineage"
        );
    }
}
