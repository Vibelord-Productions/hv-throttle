/// Usage extraction from upstream responses.
///
/// - Non-streaming (application/json): parse `usage` from buffered body bytes.
/// - Streaming (text/event-stream): wrap the body with an SSE scanner that
///   extracts token counts (and the served model + time-to-first-byte) from
///   `message_start`/`message_delta` events and calls a callback on stream
///   end — zero added latency.
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::{Body, BodyDataStream};
use axum::http::Response;
use bytes::{Bytes, BytesMut};
use futures_util::Stream;
use parking_lot::Mutex;

/// Source truth for a cache-read token class. `Invalid` is distinct from
/// omission so a malformed `cached_tokens > total` payload can never borrow an
/// absent-detail compatibility rule downstream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CacheReadEvidence {
    #[default]
    Unreported,
    Observed,
    Invalid,
}

impl CacheReadEvidence {
    pub fn is_observed(self) -> bool {
        self == Self::Observed
    }

    fn rank(self) -> u8 {
        match self {
            Self::Unreported => 0,
            Self::Invalid => 1,
            Self::Observed => 2,
        }
    }
}

/// Terminal usage lifted from one response. Components stay SEPARATE (§1).
/// Anthropic's `input_tokens` is the UNCACHED logical input and reports the
/// cached bulk under `cache_read`/`cache_creation`; native OpenAI's
/// `input_tokens`/`prompt_tokens` is the whole prompt, with the cached subset
/// optionally reported under `*_tokens_details.cached_tokens`. When that
/// detail is present and valid, this type splits the total into uncached input
/// plus cache-read tokens. When it is absent or invalid, `input` deliberately
/// retains the whole prompt and the unobserved cache-read bit marks that split
/// conservative rather than exact. `served_model` is the RESPONSE-reported model
/// (Anthropic `message_start.message.model` / OpenAI `response.model` /
/// non-streaming top-level `"model"`), `None` when absent. A struct (not a
/// tuple) prevents a new field from silently reordering arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamUsage {
    /// Provider-primary input tokens: Anthropic's uncached remainder, native
    /// OpenAI's total minus a valid cached-token detail, or the whole OpenAI
    /// prompt when that optional detail is absent/invalid.
    pub input: u64,
    /// Whether `input` came from an actual provider usage field. A numeric zero
    /// without this bit is an unavailable value, not a measured zero.
    pub input_observed: bool,
    /// Output tokens.
    pub output: u64,
    /// Whether `output` came from an actual provider usage field.
    pub output_observed: bool,
    /// Output tokens acknowledged at the downstream body-consumer boundary.
    /// This advances only when the consumer polls past the chunk carrying the
    /// provider usage snapshot; dropping that chunk cannot masquerade as full
    /// delivery.
    pub delivered_output: u64,
    /// Whether a downstream-consumed usage snapshot established
    /// `delivered_output`. False means unknown, including a stream that ended
    /// before the provider supplied any output usage.
    pub delivered_output_observed: bool,
    /// Cache-READ input tokens (Anthropic `cache_read_input_tokens`; native
    /// OpenAI's valid `*_tokens_details.cached_tokens` subset).
    pub cache_read: u64,
    /// Whether the provider supplied a valid cache-read class, omitted its
    /// optional detail, or supplied a malformed detail.
    pub cache_read_evidence: CacheReadEvidence,
    /// Cache-CREATION input tokens (Anthropic `cache_creation_input_tokens`; 0 for OpenAI).
    pub cache_creation: u64,
    /// Whether the provider supplied `cache_creation_input_tokens`.
    pub cache_creation_observed: bool,
    /// Anthropic's per-TTL split of `cache_creation`
    /// (`usage.cache_creation.ephemeral_{5m,1h}_input_tokens`). It is
    /// evidence for pricing only: [`crate::pricing::cache_write_classes`]
    /// trusts it when it sums to `cache_creation` and otherwise prices
    /// conservatively (BEY-7208).
    pub cache_write_split: crate::pricing::CacheWriteSplit,
    /// Whole-prompt/output counts are valid; the only malformed evidence is
    /// OpenAI's optional cache detail. The settlement gate separately checks
    /// terminal truth before the conservative price, never an exact cache refund.
    pub conservative_prompt_observed: bool,
    /// Response-reported served model, `None` when the response carried none.
    pub served_model: Option<String>,
    /// Elapsed ms to the first upstream body byte (0 = unknown, e.g. a buffered
    /// non-streaming response). Feeds BOTH the legacy streaming `record_ttfb` sink
    /// AND the shadow observation's `ObservationTiming.first_token_ms`: the EOF tap
    /// maps this into its shared-clock mono domain so `first_token − enqueued ==
    /// ttfb_ms` in the live throughput projection.
    pub ttfb_ms: u64,
    /// Whether any upstream response-body chunk was actually observed. Kept
    /// separate from `ttfb_ms`: zero is a timing sentinel, not permission to
    /// fabricate a first-token boundary for a body dropped before its first poll.
    pub first_body_observed: bool,
    /// True only when the wrapped body reached upstream EOF. Drop/error paths
    /// still publish partial usage but are not mislabeled as successful EOF.
    pub clean_eof: bool,
    /// `Some(true)` only when the downstream response-body consumer dropped the
    /// body before acknowledging EOF. An upstream body error also has
    /// `clean_eof = false`, but carries `Some(false)` so provider partial
    /// delivery cannot masquerade as a client disconnect. `None` is retained
    /// for callers that genuinely lack terminal-cause evidence.
    pub consumer_cancelled: Option<bool>,
    /// Monotonic native terminal boundary; never serialized as wall time.
    pub semantic_terminal_at: Option<tokio::time::Instant>,
}

/// Provider-native usage carried across a response-translation boundary.
///
/// Cross-protocol response translators are presentation adapters: their
/// client-facing bytes are not accounting authority. Buffered translations
/// retain the provider parse directly. Streaming translations retain a shared
/// snapshot that advances as the provider stream is consumed, including before
/// downstream EOF, so a client disconnect cannot erase already-observed native
/// usage or turn a translator's compatibility zero into measured provider zero.
#[derive(Clone)]
pub enum ProviderUsageEvidence {
    Buffered(UsageEvidence),
    Streaming(UsageCapture),
}

impl ProviderUsageEvidence {
    pub fn buffered(usage: StreamUsage) -> Self {
        Self::Buffered(UsageEvidence {
            usage,
            ..UsageEvidence::default()
        })
    }

    pub fn snapshot(&self) -> UsageEvidence {
        match self {
            Self::Buffered(usage) => usage.clone(),
            Self::Streaming(capture) => capture.snapshot(),
        }
    }

    /// Replace provider-accounting fields while preserving the client-facing
    /// body terminal. Delivery is established by the translated body consumer,
    /// but its token amount comes only from the provider-native snapshot.
    pub fn apply_to(&self, translated: &mut StreamUsage) -> UsageEvidence {
        let evidence = self.snapshot();
        let provider = &evidence.usage;
        let translated_delivery = translated
            .delivered_output_observed
            .then_some(translated.delivered_output);
        let complete_response_acknowledged = translated.clean_eof && provider.clean_eof;

        translated.input = provider.input;
        translated.input_observed = provider.input_observed;
        translated.output = provider.output;
        translated.output_observed = provider.output_observed;
        translated.cache_read = provider.cache_read;
        translated.cache_read_evidence = provider.cache_read_evidence;
        translated.cache_creation = provider.cache_creation;
        translated.cache_creation_observed = provider.cache_creation_observed;
        translated.cache_write_split = provider.cache_write_split;
        translated.conservative_prompt_observed = provider.conservative_prompt_observed;
        translated.served_model.clone_from(&provider.served_model);
        translated.semantic_terminal_at = provider.semantic_terminal_at;

        // A full clean terminal on both sides proves the translated response was
        // consumed even when that client protocol has no usage field. Before
        // that terminal, join only an exact acknowledged value: a translator's
        // synthetic compatibility zero must never promote a later native
        // nonzero output snapshot into false delivery.
        if provider.output_observed
            && (complete_response_acknowledged || translated_delivery == Some(provider.output))
        {
            translated.delivered_output = provider.output;
            translated.delivered_output_observed = true;
        } else {
            translated.delivered_output = 0;
            translated.delivered_output_observed = false;
        }

        if matches!(self, Self::Streaming(_)) {
            // A translator may emit a synthetic preamble before polling the
            // provider. Timing and first-body evidence therefore also belong to
            // the native side for streaming translations.
            translated.ttfb_ms = provider.ttfb_ms;
            translated.first_body_observed = provider.first_body_observed;
        }
        evidence
    }
}

#[derive(Clone, Default)]
pub struct UsageCapture(Arc<Mutex<UsageEvidence>>);

impl UsageCapture {
    fn publish(&self, usage: UsageEvidence) {
        *self.0.lock() = usage;
    }

    fn snapshot(&self) -> UsageEvidence {
        self.0.lock().clone()
    }
}

/// Whether the provider supplied enough terminal evidence to price the usage
/// as an exact final amount.
///
/// Only [`Definitive`](Self::Definitive) may settle a reserved dispatch to
/// actual microdollars. Every other value preserves the tokens observed so far
/// for diagnostics, but the dispatch remains conservatively provisional.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageCompleteness {
    /// A provider terminal was observed with explicit input and output counts.
    Definitive,
    /// A clean response ended without any provider usage fields.
    #[default]
    Absent,
    /// JSON or a usage-bearing field was syntactically/type-invalid.
    Malformed,
    /// Some usage was observed, but no complete provider terminal established
    /// both required token counts (including `response.incomplete`).
    Partial,
    /// The upstream body stream produced an error before definitive usage.
    StreamError,
    /// The response body was dropped before definitive terminal usage.
    Dropped,
}

impl UsageCompleteness {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Definitive => "definitive",
            Self::Absent => "absent",
            Self::Malformed => "malformed",
            Self::Partial => "partial",
            Self::StreamError => "stream_error",
            Self::Dropped => "dropped",
        }
    }

    pub const fn is_definitive(self) -> bool {
        matches!(self, Self::Definitive)
    }
}

/// Bounded machine-readable failure codes carried by a Responses
/// `response.failed` terminal or an SSE `error` event. The scanner
/// deliberately retains no provider message or other response-body text.
///
/// The Codex 0.166.0 codes (`rate_limit_exceeded`,
/// `policy_capacity_unavailable`, `model_not_found`, `credit_balance_exhausted`,
/// `flex_unavailable`; BEY-7181) are typed so that capacity, model, billing and
/// policy outcomes stay separate ([`FailureClass`]). Only a capacity outcome is
/// a replay candidate, and replay still requires request replay safety and the
/// proxy's retry budget (`codex_retry`).
///
/// Persistence: the request log stores this code inside `AttemptOutcome`.
/// Serialization keeps the four predecessor spellings and writes every newer
/// code as `other`, so a rollback binary still decodes the durable state file
/// (an unknown variant would fail the whole JSON state load). Deserialization
/// accepts every spelling. The typed code is carried by live classification,
/// counters and log lines. Recorded in `docs/master-datamodel.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseFailureCode {
    ServerIsOverloaded,
    SlowDown,
    /// A generic HTTP-200 `response.failed` carrying `error.code = server_error`:
    /// a transient, backend-wide fault (not an account-capacity signal) that is
    /// safe to replay before any client commitment. It never benches the
    /// physical account, so `is_overload` stays false for it.
    ServerError,
    /// `rate_limit_exceeded`: an account-scoped rate refusal. The pinned client
    /// maps it together with `slow_down`, so it benches like `slow_down`.
    RateLimitExceeded,
    /// `policy_capacity_unavailable`: server-confirmed capacity failure on a
    /// policy-restricted route. Capacity, but not account-specific, so it
    /// never benches the physical account.
    PolicyCapacityUnavailable,
    /// `model_not_found`: a model outcome (rollout or tier), terminal in the
    /// pinned client. Never capacity, never billing.
    ModelNotFound,
    /// `credit_balance_exhausted`: a billing outcome, terminal in the pinned
    /// client (`QuotaExceeded`). Never capacity, never replayed.
    CreditBalanceExhausted,
    /// `flex_unavailable`: the requested flex service tier cannot be honoured;
    /// a policy outcome, terminal in the pinned client. Never replayed.
    FlexUnavailable,
    Other,
}

/// Which authority a typed failure speaks for. Kept separate so a model
/// rollout can never read as billing loss and a billing refusal can never be
/// replayed as transient capacity (BEY-7181, BEY-7007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// Temporary provider capacity (overload, rate, backend fault).
    Capacity,
    /// The requested model is not available to this account.
    Model,
    /// Credit or spend authority is exhausted.
    Billing,
    /// A request policy (service tier) cannot be honoured.
    Policy,
    /// No recognized machine code.
    Unclassified,
}

impl FailureClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Capacity => "capacity",
            Self::Model => "model",
            Self::Billing => "billing",
            Self::Policy => "policy",
            Self::Unclassified => "unclassified",
        }
    }
}

impl ResponseFailureCode {
    /// Every typed (non-`Other`) code, for exhaustive tests and docs.
    pub const TYPED: [ResponseFailureCode; 8] = [
        Self::ServerIsOverloaded,
        Self::SlowDown,
        Self::ServerError,
        Self::RateLimitExceeded,
        Self::PolicyCapacityUnavailable,
        Self::ModelNotFound,
        Self::CreditBalanceExhausted,
        Self::FlexUnavailable,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerIsOverloaded => "server_is_overloaded",
            Self::SlowDown => "slow_down",
            Self::ServerError => "server_error",
            Self::RateLimitExceeded => "rate_limit_exceeded",
            Self::PolicyCapacityUnavailable => "policy_capacity_unavailable",
            Self::ModelNotFound => "model_not_found",
            Self::CreditBalanceExhausted => "credit_balance_exhausted",
            Self::FlexUnavailable => "flex_unavailable",
            Self::Other => "response_failed",
        }
    }

    /// The spelling written to durable state. Predecessor binaries know only
    /// the first four codes and `other`; every newer code persists as `other`.
    pub const fn persisted_str(self) -> &'static str {
        match self {
            Self::ServerIsOverloaded => "server_is_overloaded",
            Self::SlowDown => "slow_down",
            Self::ServerError => "server_error",
            Self::RateLimitExceeded
            | Self::PolicyCapacityUnavailable
            | Self::ModelNotFound
            | Self::CreditBalanceExhausted
            | Self::FlexUnavailable
            | Self::Other => "other",
        }
    }

    /// Exact machine code to typed failure. Message text is never authority.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::TYPED.into_iter().find(|typed| typed.as_str() == code)
    }

    pub const fn class(self) -> FailureClass {
        match self {
            Self::ServerIsOverloaded
            | Self::SlowDown
            | Self::ServerError
            | Self::RateLimitExceeded
            | Self::PolicyCapacityUnavailable => FailureClass::Capacity,
            Self::ModelNotFound => FailureClass::Model,
            Self::CreditBalanceExhausted => FailureClass::Billing,
            Self::FlexUnavailable => FailureClass::Policy,
            Self::Other => FailureClass::Unclassified,
        }
    }

    /// A provider overload or rate refusal: the codes the pinned client
    /// reports as "at capacity". Whether one benches the physical account is
    /// [`Self::benches_account`], not this.
    pub const fn is_overload(self) -> bool {
        matches!(
            self,
            Self::ServerIsOverloaded | Self::SlowDown | Self::RateLimitExceeded
        )
    }

    /// An account-scoped rate refusal: the only in-stream failures that bench
    /// the physical account (FLE-438). `server_is_overloaded` is the
    /// provider's model-level condition, like `server_error`: every account
    /// of the pool meets it at once, so benching the account that happened to
    /// carry the request drains the pool into "all cooling" and avoids
    /// nothing.
    pub const fn benches_account(self) -> bool {
        matches!(self, Self::SlowDown | Self::RateLimitExceeded)
    }

    /// True for a provider capacity refusal (overload, slow-down, rate limit,
    /// policy-route capacity, or a generic backend `server_error`) — the codes
    /// that count toward an account's capacity-flag rate. Model, billing,
    /// policy and unrecognized failures do not.
    pub const fn is_capacity(self) -> bool {
        matches!(self.class(), FailureClass::Capacity)
    }

    /// Whether a complete pre-output refusal with this code may be replayed.
    /// Only capacity qualifies; the caller still owns request replay safety,
    /// the retry budget and the deadline.
    pub const fn is_replay_candidate(self) -> bool {
        self.is_capacity()
    }
}

impl serde::Serialize for ResponseFailureCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.persisted_str())
    }
}

/// Semantic terminal observed in an OpenAI Responses stream. This is separate
/// from transport EOF: a provider can cleanly close an HTTP 200 SSE body after
/// emitting `response.failed`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SseSemanticTerminal {
    #[default]
    Absent,
    Completed,
    Incomplete,
    Failed(ResponseFailureCode),
}

impl SseSemanticTerminal {
    pub const fn is_overload(self) -> bool {
        matches!(self, Self::Failed(code) if code.is_overload())
    }

    const fn precedence(self) -> u8 {
        match self {
            Self::Absent => 0,
            Self::Completed => 1,
            Self::Incomplete => 2,
            Self::Failed(_) => 3,
        }
    }
}

/// Usage values plus the evidence class that determines whether they may be
/// treated as final. Keeping this separate from [`StreamUsage`] preserves the
/// existing telemetry/accounting callback while giving reserved-capacity
/// settlement a fail-closed API.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UsageEvidence {
    pub usage: StreamUsage,
    pub completeness: UsageCompleteness,
    pub semantic_terminal: SseSemanticTerminal,
}

impl UsageEvidence {
    /// Borrow exact usage only when a definitive provider terminal proved it.
    pub fn definitive(&self) -> Option<&StreamUsage> {
        self.completeness.is_definitive().then_some(&self.usage)
    }

    /// Consume this evidence and return usage only when it is definitive.
    pub fn into_definitive(self) -> Option<StreamUsage> {
        self.completeness.is_definitive().then_some(self.usage)
    }
}

/// Compatibility completion callback, invoked exactly once per response on
/// EOF, stream error, or drop. It preserves the historical value-only shape;
/// settlement that needs terminal truth must use [`OnUsageEvidence`].
pub type OnComplete = Arc<dyn Fn(StreamUsage) + Send + Sync + 'static>;

/// Fail-closed completion callback for reserved dispatch settlement.
pub type OnUsageEvidence = Arc<dyn Fn(UsageEvidence) + Send + Sync + 'static>;

/// Codex-native rate-limit snapshot lifted out of the SSE stream.
pub type OnCodexRate = Arc<dyn Fn(CodexRateUpdate) + Send + Sync + 'static>;

// ---------------------------------------------------------------------------
// Non-streaming usage extraction
// ---------------------------------------------------------------------------

/// Compatibility view of [`extract_usage_evidence_from_json`]. Existing
/// telemetry consumers retain the token values they historically received;
/// money-sensitive callers must use the evidence-bearing API instead of
/// interpreting its all-zero fallback as provider truth.
pub fn extract_usage_from_json(body: &[u8]) -> StreamUsage {
    extract_usage_evidence_from_json(body).usage
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumberField {
    Missing,
    Value(u64),
    Malformed,
}

impl NumberField {
    fn value_or_zero(self) -> u64 {
        match self {
            Self::Value(value) => value,
            Self::Missing | Self::Malformed => 0,
        }
    }

    fn is_present(self) -> bool {
        !matches!(self, Self::Missing)
    }

    fn is_value(self) -> bool {
        matches!(self, Self::Value(_))
    }
}

/// Split a provider's total prompt count into the two price classes represented
/// by [`StreamUsage`]. Anthropic already reports uncached and cache-read counts
/// separately. OpenAI Responses reports a total `input_tokens` plus cached
/// tokens nested under `input_tokens_details`; cached tokens must never exceed
/// that total. A conflicting/malformed relation is retained for diagnostics but
/// marks terminal evidence non-definitive.
fn priced_input_fields(usage: &serde_json::Value) -> (NumberField, NumberField, bool) {
    let input_total = u64_field(usage, "input_tokens");
    let prompt_total = u64_field(usage, "prompt_tokens");
    let total = if input_total.is_present() {
        input_total
    } else {
        prompt_total
    };
    let direct_cache = u64_field(usage, "cache_read_input_tokens");
    let cache_creation = u64_field(usage, "cache_creation_input_tokens");
    let nested = |key: &str| match usage.get(key) {
        None => NumberField::Missing,
        Some(details) if details.is_object() => u64_field(details, "cached_tokens"),
        Some(_) => NumberField::Malformed,
    };
    let input_cache = nested("input_tokens_details");
    let prompt_cache = nested("prompt_tokens_details");
    let (nested_cache, mismatched_detail) = if input_total.is_present() {
        (
            input_cache,
            !input_cache.is_present() && prompt_cache.is_present(),
        )
    } else if prompt_total.is_present() {
        (
            prompt_cache,
            !prompt_cache.is_present() && input_cache.is_present(),
        )
    } else if input_cache.is_present() {
        (input_cache, true)
    } else if prompt_cache.is_present() {
        (prompt_cache, true)
    } else {
        (NumberField::Missing, false)
    };
    // Either direct Anthropic cache class makes input_tokens an uncached count;
    // nested OpenAI detail makes it a total. A hybrid cannot authorize money.
    let direct_anthropic_classes = direct_cache.is_present() || cache_creation.is_present();
    let conflicting_cache_classes = direct_anthropic_classes && nested_cache.is_present();
    let invalid_relation = match (total, nested_cache) {
        (NumberField::Value(total), NumberField::Value(cached)) => cached > total,
        (NumberField::Value(_), NumberField::Missing)
        | (NumberField::Malformed, NumberField::Missing)
        | (NumberField::Missing, NumberField::Missing) => false,
        (_, NumberField::Malformed) | (NumberField::Missing, NumberField::Value(_)) => true,
        (NumberField::Malformed, NumberField::Value(_)) => true,
    };
    let uncached = match (total, nested_cache) {
        _ if direct_anthropic_classes => total,
        (NumberField::Value(total), NumberField::Value(cached)) if cached <= total => {
            NumberField::Value(total - cached)
        }
        _ => total,
    };
    let cache_read = if direct_anthropic_classes {
        direct_cache
    } else if mismatched_detail || invalid_relation {
        // A nested OpenAI cache class is usable only as a subset of its
        // matching total. Retain the whole prompt in `uncached`, but do not
        // leak an impossible/mismatched numeric detail into compatibility
        // telemetry: callers that do not consume `UsageCompleteness` could
        // otherwise double count more cache-read input than the provider's
        // own total. `Malformed` preserves the typed invalid-evidence signal.
        NumberField::Malformed
    } else {
        nested_cache
    };
    (
        uncached,
        cache_read,
        conflicting_cache_classes || mismatched_detail || invalid_relation,
    )
}

fn only_optional_cache_is_malformed(usage: &serde_json::Value) -> bool {
    let (input, cache_read, _) = priced_input_fields(usage);
    input.is_value()
        && cache_read == NumberField::Malformed
        && !u64_field(usage, "cache_read_input_tokens").is_present()
        && !u64_field(usage, "cache_creation_input_tokens").is_present()
}

/// Extract non-streaming usage together with explicit terminal completeness.
/// Invalid JSON is `Malformed`; a valid response with no usage is `Absent`;
/// one missing required token count or a `response.incomplete` terminal is
/// `Partial`. Explicit zero input and output counts are definitive.
pub fn extract_usage_evidence_from_json(body: &[u8]) -> UsageEvidence {
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) else {
        return UsageEvidence {
            usage: StreamUsage {
                first_body_observed: !body.is_empty(),
                clean_eof: true,
                consumer_cancelled: Some(false),
                ..StreamUsage::default()
            },
            completeness: UsageCompleteness::Malformed,
            semantic_terminal: SseSemanticTerminal::Absent,
        };
    };
    extract_usage_evidence_from_value(&root)
}

fn extract_usage_evidence_from_value(root: &serde_json::Value) -> UsageEvidence {
    if !root.is_object() {
        return UsageEvidence {
            usage: StreamUsage {
                first_body_observed: true,
                clean_eof: true,
                consumer_cancelled: Some(false),
                ..StreamUsage::default()
            },
            completeness: UsageCompleteness::Malformed,
            semantic_terminal: SseSemanticTerminal::Absent,
        };
    }

    // Native Responses transports use both shapes in production: the ordinary
    // response object has top-level `usage`, while a completed-event envelope
    // nests the same object under `response`. Codex 0.146 emits the latter for
    // non-streaming `/backend-api/codex/responses` calls. Treating only the
    // first shape as valid recorded every successful Codex turn as zero tokens.
    let response = match root.get("response") {
        Some(response) if response.is_object() => response,
        Some(_) => {
            return UsageEvidence {
                usage: StreamUsage {
                    first_body_observed: true,
                    clean_eof: true,
                    consumer_cancelled: Some(false),
                    ..StreamUsage::default()
                },
                completeness: UsageCompleteness::Malformed,
                semantic_terminal: SseSemanticTerminal::Absent,
            };
        }
        None => root,
    };
    let usage_value =
        response
            .get("usage")
            .or_else(|| match root.get("type").and_then(|kind| kind.as_str()) {
                Some("response.completed" | "response.incomplete") => root.get("usage"),
                _ => None,
            });
    let Some(usage) = usage_value else {
        return UsageEvidence {
            usage: StreamUsage {
                served_model: nonempty_str(&response["model"]),
                first_body_observed: true,
                clean_eof: true,
                consumer_cancelled: Some(false),
                ..StreamUsage::default()
            },
            completeness: if matches!(
                root.get("type").and_then(|kind| kind.as_str()),
                Some("response.incomplete" | "response.failed")
            ) {
                UsageCompleteness::Partial
            } else {
                UsageCompleteness::Absent
            },
            semantic_terminal: semantic_terminal_from_value(root),
        };
    };
    if !usage.is_object() {
        return UsageEvidence {
            usage: StreamUsage {
                served_model: nonempty_str(&response["model"]),
                first_body_observed: true,
                clean_eof: true,
                consumer_cancelled: Some(false),
                ..StreamUsage::default()
            },
            completeness: UsageCompleteness::Malformed,
            semantic_terminal: semantic_terminal_from_value(root),
        };
    }

    // Accept both Anthropic and OpenAI spellings while keeping OpenAI's cached
    // subset out of uncached input pricing.
    let (input, cache_read, invalid_input_relation) = priced_input_fields(usage);
    let output = first_u64_field(usage, &["output_tokens", "completion_tokens"]);
    let cache_creation = u64_field(usage, "cache_creation_input_tokens");
    let conservative_prompt_observed = only_optional_cache_is_malformed(usage)
        && output.is_value()
        && root.get("type").and_then(|kind| kind.as_str()) != Some("response.incomplete")
        && (root.get("response").is_none()
            || root.get("type").and_then(|kind| kind.as_str()) == Some("response.completed"));
    // The served model follows the usage object: top-level for ordinary JSON,
    // nested under `response` for a completed-event envelope.
    let served_model = nonempty_str(&response["model"]);
    let usage = StreamUsage {
        input: input.value_or_zero(),
        input_observed: input.is_value(),
        output: output.value_or_zero(),
        output_observed: output.is_value(),
        delivered_output: 0,
        delivered_output_observed: false,
        cache_read: cache_read.value_or_zero(),
        cache_read_evidence: if invalid_input_relation || cache_read == NumberField::Malformed {
            CacheReadEvidence::Invalid
        } else if cache_read.is_value() {
            CacheReadEvidence::Observed
        } else {
            CacheReadEvidence::Unreported
        },
        cache_creation: cache_creation.value_or_zero(),
        cache_creation_observed: cache_creation.is_value(),
        cache_write_split: cache_write_split_from_usage(usage),
        conservative_prompt_observed,
        served_model,
        ttfb_ms: 0,
        first_body_observed: true,
        clean_eof: true,
        consumer_cancelled: Some(false),
        semantic_terminal_at: None,
    };
    let malformed = invalid_input_relation
        || [input, output, cache_read, cache_creation]
            .into_iter()
            .any(|field| field == NumberField::Malformed);
    let provider_incomplete =
        root.get("type").and_then(|kind| kind.as_str()) == Some("response.incomplete");
    let ambiguous_envelope = root.get("response").is_some()
        && !matches!(
            root.get("type").and_then(|kind| kind.as_str()),
            Some("response.completed" | "response.incomplete")
        );
    let any_present = [input, output, cache_read, cache_creation]
        .into_iter()
        .any(NumberField::is_present);
    let completeness = if malformed {
        UsageCompleteness::Malformed
    } else if provider_incomplete || ambiguous_envelope {
        UsageCompleteness::Partial
    } else if input.is_value() && output.is_value() {
        UsageCompleteness::Definitive
    } else if any_present {
        UsageCompleteness::Partial
    } else {
        UsageCompleteness::Absent
    };

    UsageEvidence {
        usage,
        completeness,
        semantic_terminal: semantic_terminal_from_value(root),
    }
}

fn semantic_terminal_from_value(value: &serde_json::Value) -> SseSemanticTerminal {
    match value.get("type").and_then(serde_json::Value::as_str) {
        Some("message_stop" | "message") => SseSemanticTerminal::Completed,
        Some("error") => SseSemanticTerminal::Failed(error_event_failure_code(value)),
        Some("response.completed") => SseSemanticTerminal::Completed,
        Some("response.incomplete") => SseSemanticTerminal::Incomplete,
        Some("response.failed") => {
            SseSemanticTerminal::Failed(response_failure_code_at(value, "/response/error/code"))
        }
        _ => SseSemanticTerminal::Absent,
    }
}

/// Machine code of one SSE `error` event, shared by the usage scanner and the
/// Codex replay prefix so both classify it identically (DEF-2109). An absent
/// code (key missing or `null`) is neutral: a later typed `response.failed`
/// decides. A present unknown or malformed code is a conflict. Never persisted;
/// the request log keeps [`ResponseFailureCode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorEventCode {
    Typed(ResponseFailureCode),
    Absent,
    Unknown,
}

/// Responses transports use both a nested error object and the flat SSE
/// error envelope. Classify only exact machine codes; message text is never
/// capacity authority. A malformed nested envelope cannot borrow a root code.
pub(crate) fn error_event_code(value: &serde_json::Value) -> ErrorEventCode {
    let code = match value.get("error") {
        Some(error) if error.is_object() => error.get("code"),
        Some(_) => return ErrorEventCode::Unknown,
        None => value.get("code"),
    };
    match code {
        None | Some(serde_json::Value::Null) => ErrorEventCode::Absent,
        code => known_failure_code(code).map_or(ErrorEventCode::Unknown, ErrorEventCode::Typed),
    }
}

/// Standalone classification: anything but a typed code stays `Other`.
pub(crate) fn error_event_failure_code(value: &serde_json::Value) -> ResponseFailureCode {
    match error_event_code(value) {
        ErrorEventCode::Typed(code) => code,
        ErrorEventCode::Absent | ErrorEventCode::Unknown => ResponseFailureCode::Other,
    }
}

fn response_failure_code_at(value: &serde_json::Value, pointer: &str) -> ResponseFailureCode {
    known_failure_code(value.pointer(pointer)).unwrap_or(ResponseFailureCode::Other)
}

fn known_failure_code(code: Option<&serde_json::Value>) -> Option<ResponseFailureCode> {
    code.and_then(serde_json::Value::as_str)
        .and_then(ResponseFailureCode::from_code)
}

/// Extract non-streaming Anthropic Messages usage for a settlement boundary
/// that requires provider-specific terminal truth. Only a top-level
/// `type=message` object with Anthropic's exact top-level usage fields can be
/// definitive. Foreign Responses/chat-completions envelopes remain
/// non-definitive even when they contain syntactically complete token counts.
pub fn extract_anthropic_message_usage_evidence_from_json(body: &[u8]) -> UsageEvidence {
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) else {
        return UsageEvidence {
            usage: StreamUsage {
                first_body_observed: !body.is_empty(),
                clean_eof: true,
                consumer_cancelled: Some(false),
                ..StreamUsage::default()
            },
            completeness: UsageCompleteness::Malformed,
            semantic_terminal: SseSemanticTerminal::Absent,
        };
    };
    let Some(root) = root.as_object() else {
        return UsageEvidence {
            usage: StreamUsage {
                first_body_observed: true,
                clean_eof: true,
                consumer_cancelled: Some(false),
                ..StreamUsage::default()
            },
            completeness: UsageCompleteness::Malformed,
            semantic_terminal: SseSemanticTerminal::Absent,
        };
    };
    let type_field = root.get("type");
    let terminal_message = type_field.and_then(serde_json::Value::as_str) == Some("message");
    let semantic_terminal = match type_field.and_then(serde_json::Value::as_str) {
        Some("message") => SseSemanticTerminal::Completed,
        Some("error") => SseSemanticTerminal::Failed(ResponseFailureCode::Other),
        _ => SseSemanticTerminal::Absent,
    };
    let malformed_type =
        type_field.is_some() && type_field.and_then(serde_json::Value::as_str).is_none();
    let served_model = root.get("model").and_then(nonempty_str);
    let Some(usage) = root.get("usage") else {
        return UsageEvidence {
            usage: StreamUsage {
                served_model,
                first_body_observed: true,
                clean_eof: true,
                consumer_cancelled: Some(false),
                ..StreamUsage::default()
            },
            completeness: if malformed_type {
                UsageCompleteness::Malformed
            } else if terminal_message {
                UsageCompleteness::Absent
            } else {
                UsageCompleteness::Partial
            },
            semantic_terminal,
        };
    };
    if !usage.is_object() {
        return UsageEvidence {
            usage: StreamUsage {
                served_model,
                first_body_observed: true,
                clean_eof: true,
                consumer_cancelled: Some(false),
                ..StreamUsage::default()
            },
            completeness: UsageCompleteness::Malformed,
            semantic_terminal,
        };
    }

    let input = u64_field(usage, "input_tokens");
    let output = u64_field(usage, "output_tokens");
    let cache_read = u64_field(usage, "cache_read_input_tokens");
    let cache_creation = u64_field(usage, "cache_creation_input_tokens");
    let evidence = StreamUsage {
        input: input.value_or_zero(),
        input_observed: input.is_value(),
        output: output.value_or_zero(),
        output_observed: output.is_value(),
        delivered_output: 0,
        delivered_output_observed: false,
        cache_read: cache_read.value_or_zero(),
        cache_read_evidence: match cache_read {
            NumberField::Value(_) => CacheReadEvidence::Observed,
            NumberField::Malformed => CacheReadEvidence::Invalid,
            NumberField::Missing => CacheReadEvidence::Unreported,
        },
        cache_creation: cache_creation.value_or_zero(),
        cache_creation_observed: cache_creation.is_value(),
        cache_write_split: cache_write_split_from_usage(usage),
        conservative_prompt_observed: false,
        served_model,
        ttfb_ms: 0,
        first_body_observed: true,
        clean_eof: true,
        consumer_cancelled: Some(false),
        semantic_terminal_at: None,
    };
    let malformed = malformed_type
        || [input, output, cache_read, cache_creation]
            .into_iter()
            .any(|field| field == NumberField::Malformed);
    let any_present = [input, output, cache_read, cache_creation]
        .into_iter()
        .any(NumberField::is_present);
    let completeness = if malformed {
        UsageCompleteness::Malformed
    } else if !terminal_message {
        UsageCompleteness::Partial
    } else if input.is_value() && output.is_value() {
        UsageCompleteness::Definitive
    } else if any_present {
        UsageCompleteness::Partial
    } else {
        UsageCompleteness::Absent
    };
    UsageEvidence {
        usage: evidence,
        completeness,
        semantic_terminal,
    }
}

/// Extract OpenAI Responses usage for a settlement boundary that requires an
/// exact provider terminal. A completed-event envelope is terminal by its
/// `type`; an ordinary Responses object is terminal only when both
/// `object=response` and `status=completed` are present. All other statuses and
/// missing/unknown status values remain non-definitive even when they carry a
/// syntactically complete usage snapshot.
///
/// [`extract_usage_evidence_from_json`] deliberately retains the historical
/// provider-generic behavior. Reserved OpenAI callers must use this function so
/// a generic usage-shaped object cannot become money authority.
pub fn extract_responses_usage_evidence_from_json(body: &[u8]) -> UsageEvidence {
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) else {
        return UsageEvidence {
            usage: StreamUsage {
                first_body_observed: !body.is_empty(),
                clean_eof: true,
                consumer_cancelled: Some(false),
                ..StreamUsage::default()
            },
            completeness: UsageCompleteness::Malformed,
            semantic_terminal: SseSemanticTerminal::Absent,
        };
    };
    let mut evidence = extract_usage_evidence_from_value(&root);
    let completed_event =
        root.get("type").and_then(|kind| kind.as_str()) == Some("response.completed");
    let response_object = root.get("object").and_then(|object| object.as_str()) == Some("response");
    let response_status = response_object
        .then(|| root.get("status").and_then(|status| status.as_str()))
        .flatten();
    let completed_object = response_status == Some("completed");
    evidence.usage.conservative_prompt_observed &= completed_event || completed_object;
    if evidence.semantic_terminal == SseSemanticTerminal::Absent {
        evidence.semantic_terminal = match response_status {
            Some("completed") => SseSemanticTerminal::Completed,
            Some("incomplete") => SseSemanticTerminal::Incomplete,
            Some("failed") => {
                SseSemanticTerminal::Failed(response_failure_code_at(&root, "/error/code"))
            }
            _ => SseSemanticTerminal::Absent,
        };
    }
    if matches!(
        evidence.semantic_terminal,
        SseSemanticTerminal::Incomplete | SseSemanticTerminal::Failed(_)
    ) && evidence.completeness == UsageCompleteness::Absent
    {
        evidence.completeness = UsageCompleteness::Partial;
    }
    if !completed_event
        && !completed_object
        && evidence.completeness == UsageCompleteness::Definitive
    {
        evidence.completeness = UsageCompleteness::Partial;
    }
    evidence
}

fn first_u64_field(obj: &serde_json::Value, keys: &[&str]) -> NumberField {
    for key in keys {
        if let Some(value) = obj.get(*key) {
            return value
                .as_u64()
                .map(NumberField::Value)
                .unwrap_or(NumberField::Malformed);
        }
    }
    NumberField::Missing
}

fn u64_field(obj: &serde_json::Value, key: &str) -> NumberField {
    obj.get(key).map_or(NumberField::Missing, |value| {
        value
            .as_u64()
            .map(NumberField::Value)
            .unwrap_or(NumberField::Malformed)
    })
}

/// Anthropic's per-TTL cache-write split from one usage object:
/// `cache_creation.ephemeral_5m_input_tokens` and
/// `cache_creation.ephemeral_1h_input_tokens` (BEY-7208). An absent or null
/// object is `Unreported`; any other shape that is not two non-negative
/// integer counts is `Invalid`, which settles at the one-hour rate.
pub fn cache_write_split_from_usage(usage: &serde_json::Value) -> crate::pricing::CacheWriteSplit {
    use crate::pricing::CacheWriteSplit;
    let Some(split) = usage.get("cache_creation").filter(|split| !split.is_null()) else {
        return CacheWriteSplit::Unreported;
    };
    match (
        u64_field(split, "ephemeral_5m_input_tokens"),
        u64_field(split, "ephemeral_1h_input_tokens"),
    ) {
        (NumberField::Value(five_minute), NumberField::Value(one_hour)) => {
            CacheWriteSplit::Reported {
                five_minute,
                one_hour,
            }
        }
        _ => CacheWriteSplit::Invalid,
    }
}

/// Fold a later additive TTL split into an earlier one. Any invalid or
/// overflowing part makes the whole split invalid (conservative pricing).
fn merge_cache_write_split(
    current: crate::pricing::CacheWriteSplit,
    next: crate::pricing::CacheWriteSplit,
) -> crate::pricing::CacheWriteSplit {
    use crate::pricing::CacheWriteSplit;
    match (current, next) {
        (current, CacheWriteSplit::Unreported) => current,
        (CacheWriteSplit::Unreported, next) => next,
        (
            CacheWriteSplit::Reported {
                five_minute: a,
                one_hour: b,
            },
            CacheWriteSplit::Reported {
                five_minute: c,
                one_hour: d,
            },
        ) => match (a.checked_add(c), b.checked_add(d)) {
            (Some(five_minute), Some(one_hour)) => CacheWriteSplit::Reported {
                five_minute,
                one_hour,
            },
            _ => CacheWriteSplit::Invalid,
        },
        _ => CacheWriteSplit::Invalid,
    }
}

/// Extract the prompt-side pricing classes from one provider usage object.
///
/// Anthropic reports uncached/cache-read/cache-creation as independent fields.
/// OpenAI reports a total prompt plus an optional cached subset. The latter is
/// exact only when the subset is numeric and no larger than the total. An
/// absent or invalid detail deliberately leaves the whole prompt in `input`
/// and cache-read unobserved, so downstream pricing can retain a conservative
/// whole-prompt classification instead of inventing a zero cache hit.
#[derive(Clone, Copy)]
struct PromptUsageComponents {
    input: Option<u64>,
    cache_read: Option<u64>,
    cache_creation: Option<u64>,
    cache_write_split: crate::pricing::CacheWriteSplit,
    cache_read_evidence: CacheReadEvidence,
    malformed: bool,
    cache_only_malformed: bool,
}

fn prompt_usage_components(usage: &serde_json::Value) -> PromptUsageComponents {
    let (input, cache_read, invalid_relation) = priced_input_fields(usage);
    let cache_creation = u64_field(usage, "cache_creation_input_tokens");
    let malformed = invalid_relation
        || [input, cache_read, cache_creation]
            .into_iter()
            .any(|field| field == NumberField::Malformed);
    PromptUsageComponents {
        input: match input {
            NumberField::Value(value) => Some(value),
            NumberField::Missing | NumberField::Malformed => None,
        },
        cache_read: match cache_read {
            NumberField::Value(value) => Some(value),
            NumberField::Missing | NumberField::Malformed => None,
        },
        cache_creation: match cache_creation {
            NumberField::Value(value) => Some(value),
            NumberField::Missing | NumberField::Malformed => None,
        },
        cache_write_split: cache_write_split_from_usage(usage),
        cache_read_evidence: if invalid_relation || cache_read == NumberField::Malformed {
            CacheReadEvidence::Invalid
        } else if cache_read.is_value() {
            CacheReadEvidence::Observed
        } else {
            CacheReadEvidence::Unreported
        },
        malformed,
        cache_only_malformed: only_optional_cache_is_malformed(usage),
    }
}

/// The value as a non-empty owned string, else `None`.
fn nonempty_str(v: &serde_json::Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(ToOwned::to_owned)
}

// ---------------------------------------------------------------------------
// Streaming detection
// ---------------------------------------------------------------------------

pub fn is_streaming_response(resp: &Response<Body>) -> bool {
    resp.headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("text/event-stream"))
}

// ---------------------------------------------------------------------------
// SSE scanner stream adapter
// ---------------------------------------------------------------------------

/// Wraps a `Body` stream, scanning SSE events for token usage and the served
/// model. Every byte is forwarded immediately; `on_complete` receives the
/// historical value-only view once when the stream ends. `req_start_ms` anchors
/// the time-to-first-byte measurement (elapsed at the first polled body chunk).
pub fn wrap_streaming_body(body: Body, req_start_ms: u64, on_complete: OnComplete) -> Body {
    let on_evidence: OnUsageEvidence = Arc::new(move |evidence| on_complete(evidence.usage));
    wrap_streaming_body_with_usage_evidence(body, req_start_ms, on_evidence)
}

/// Wrap an SSE body and report fail-closed terminal usage evidence. Bytes are
/// relayed unchanged and without buffering; the callback runs exactly once on
/// provider terminal EOF, stream error, or body drop.
pub fn wrap_streaming_body_with_usage_evidence(
    body: Body,
    req_start_ms: u64,
    on_complete: OnUsageEvidence,
) -> Body {
    Body::from_stream(SseScanner::new(
        body.into_data_stream(),
        req_start_ms,
        on_complete,
        None,
        None,
        SseTerminalPolicy::Compatible,
    ))
}

/// Wrap an Anthropic Messages SSE body for a settlement boundary that requires
/// provider-specific terminal truth. Only Anthropic `message_start` and
/// `message_delta` events contribute token counts, and only `message_stop` can
/// make those counts definitive. Foreign `[DONE]`, `response.completed`, and
/// generic usage-bearing values remain non-definitive.
pub fn wrap_anthropic_streaming_body_with_usage_evidence(
    body: Body,
    req_start_ms: u64,
    on_complete: OnUsageEvidence,
) -> Body {
    Body::from_stream(SseScanner::new(
        body.into_data_stream(),
        req_start_ms,
        on_complete,
        None,
        None,
        SseTerminalPolicy::AnthropicMessageStop,
    ))
}

/// Callback for a `fallback_credit_token` minted on an Anthropic stream. The
/// token is opaque sensitive data: the callback must not log or persist it.
pub type OnCreditMint = Arc<dyn Fn(&str) + Send + Sync>;

/// [`wrap_anthropic_streaming_body_with_usage_evidence`] that also reports
/// a refusal-fallback credit minted on a `message_delta`
/// (`delta.stop_details.fallback_credit_token`) to `on_credit_mint`, at most
/// once, as soon as the event is parsed (WP-2 step 5, BEY-7180). Bytes and
/// usage evidence are identical to the plain wrapper.
pub fn wrap_anthropic_streaming_body_with_usage_evidence_and_credit_mint(
    body: Body,
    req_start_ms: u64,
    on_complete: OnUsageEvidence,
    on_credit_mint: OnCreditMint,
) -> Body {
    let mut scanner = SseScanner::new(
        body.into_data_stream(),
        req_start_ms,
        on_complete,
        None,
        None,
        SseTerminalPolicy::AnthropicMessageStop,
    );
    scanner.on_credit_mint = Some(on_credit_mint);
    Body::from_stream(scanner)
}

/// Wrap an OpenAI Responses SSE body for a settlement boundary that requires
/// provider-specific terminal truth. A bare `[DONE]`, an Anthropic
/// `message_stop`, or a raw usage-bearing JSON value is not a Responses
/// terminal: only `response.completed` can make the evidence definitive.
/// `response.incomplete`, malformed usage, stream errors, and body drops remain
/// explicitly non-definitive.
pub fn wrap_responses_streaming_body_with_usage_evidence(
    body: Body,
    req_start_ms: u64,
    on_complete: OnUsageEvidence,
) -> Body {
    Body::from_stream(SseScanner::new(
        body.into_data_stream(),
        req_start_ms,
        on_complete,
        None,
        None,
        SseTerminalPolicy::ResponsesCompleted,
    ))
}

/// Wrap a provider-native stream before response translation. The returned
/// evidence is updated after every parsed chunk and again at terminal, while
/// the body bytes remain unchanged for the translator.
pub fn capture_streaming_usage(body: Body, req_start_ms: u64) -> (Body, ProviderUsageEvidence) {
    capture_streaming_usage_for(body, req_start_ms, false)
}

/// Provider-format policy; legacy conversation and Chat Completions retain compatibility.
pub(crate) fn capture_streaming_usage_for(
    body: Body,
    req_start_ms: u64,
    messages: bool,
) -> (Body, ProviderUsageEvidence) {
    let capture = UsageCapture::default();
    let wrapped = Body::from_stream(SseScanner::new(
        body.into_data_stream(),
        req_start_ms,
        Arc::new(|_| {}),
        None,
        Some(capture.clone()),
        if messages {
            SseTerminalPolicy::AnthropicMessageStop
        } else {
            SseTerminalPolicy::Compatible
        },
    ));
    (wrapped, ProviderUsageEvidence::Streaming(capture))
}

/// Wrap an already-buffered response so provider usage and downstream delivery
/// do not collapse into one parse-time value. The usage snapshot is acknowledged
/// only when the body consumer advances past the data chunk. Dropping after the
/// chunk was produced but before that acknowledgement publishes an explicitly
/// unknown/zero delivered count while retaining provider-generated usage.
pub fn wrap_buffered_body(bytes: Bytes, mut usage: StreamUsage, on_complete: OnComplete) -> Body {
    usage.delivered_output = 0;
    usage.delivered_output_observed = false;
    usage.clean_eof = false;
    Body::from_stream(BufferedDelivery::new(bytes, usage, on_complete))
}

struct BufferedDelivery {
    bytes: Option<Bytes>,
    usage: Option<StreamUsage>,
    on_complete: OnComplete,
}

impl BufferedDelivery {
    fn new(bytes: Bytes, usage: StreamUsage, on_complete: OnComplete) -> Self {
        Self {
            bytes: Some(bytes),
            usage: Some(usage),
            on_complete,
        }
    }

    fn settle(&mut self, delivered: bool) {
        let Some(mut usage) = self.usage.take() else {
            return;
        };
        usage.clean_eof = delivered;
        usage.consumer_cancelled = Some(!delivered);
        if delivered && usage.output_observed {
            usage.delivered_output = usage.output;
            usage.delivered_output_observed = true;
        }
        (self.on_complete)(usage);
    }
}

impl Stream for BufferedDelivery {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(bytes) = self.bytes.take() {
            return Poll::Ready(Some(Ok(bytes)));
        }
        // A second poll is the body-consumer acknowledgement for the sole data
        // chunk. Merely constructing/yielding the chunk is not counted.
        self.settle(true);
        Poll::Ready(None)
    }
}

impl Drop for BufferedDelivery {
    fn drop(&mut self) {
        self.settle(false);
    }
}

#[derive(Debug, Clone)]
pub struct CodexRateUpdate {
    pub primary_used_percent: Option<f64>,
    pub primary_reset_at: Option<u64>,
    /// True rolling-window duration of the primary window, in seconds, when the
    /// backend reports it (`window_minutes`/`limit_window_seconds`). `None` when
    /// the payload omits it; the consumer then falls back to the 5h default.
    pub primary_window_secs: Option<u64>,
    /// RAW relative reset (`reset_after_seconds`) for the primary window, when
    /// the payload carries only the relative form. Deliberately NOT anchored
    /// here: the parser makes no clock call (0.3.2-A D2), so the consumer's one
    /// wall sample anchors it and the clamp origin and record stamp agree.
    pub primary_reset_after_secs: Option<u64>,
    pub secondary_used_percent: Option<f64>,
    pub secondary_reset_at: Option<u64>,
    /// True rolling-window duration of the secondary window, in seconds. `None`
    /// falls back to the 7d default.
    pub secondary_window_secs: Option<u64>,
    /// RAW relative reset for the secondary window; see
    /// [`Self::primary_reset_after_secs`].
    pub secondary_reset_after_secs: Option<u64>,
}

/// Cap a backend-reported window reset to `now + the window's true duration`.
///
/// An exhausted window's reset can never legitimately be farther out than the
/// window itself is long. The ChatGPT backend reports a long-cycle limit in the
/// `primary` slot; storing its far-future reset as the "5h" reset froze
/// exhausted accounts benched for days (`is_exhausted` holds while
/// `reset > now`). Clamping to `now + window_secs` (falling back to a caller
/// default when the payload omits the duration) guarantees an exhausted account
/// is re-probed within its real window. The clamp only ever SHORTENS an
/// over-long bench, so a genuinely long, backend-declared window is preserved.
pub fn clamp_window_reset(
    now_secs: u64,
    reset: Option<u64>,
    window_secs: Option<u64>,
    default_secs: u64,
) -> Option<u64> {
    let cap = now_secs.saturating_add(window_secs.unwrap_or(default_secs));
    reset.map(|r| r.min(cap))
}

pub fn wrap_streaming_body_with_codex_rates(
    body: Body,
    req_start_ms: u64,
    on_complete: OnComplete,
    on_rate: OnCodexRate,
) -> Body {
    let on_evidence: OnUsageEvidence = Arc::new(move |evidence| on_complete(evidence.usage));
    wrap_streaming_body_with_codex_rates_and_usage_evidence(
        body,
        req_start_ms,
        on_evidence,
        on_rate,
    )
}

pub fn wrap_streaming_body_with_codex_rates_and_usage_evidence(
    body: Body,
    req_start_ms: u64,
    on_complete: OnUsageEvidence,
    on_rate: OnCodexRate,
) -> Body {
    Body::from_stream(SseScanner::new(
        body.into_data_stream(),
        req_start_ms,
        on_complete,
        Some(on_rate),
        None,
        SseTerminalPolicy::ResponsesCompleted,
    ))
}

/// Which token-bearing SSE event the current `data:` line belongs to. Set by
/// the preceding `event:` line and cleared after each `data:` line is parsed.
#[derive(Default, Clone, Copy)]
enum EventKind {
    #[default]
    Other,
    AnthropicStart,
    AnthropicDelta,
    AnthropicStop,
}

#[derive(Clone, Copy)]
enum StreamEnd {
    Eof,
    Error,
    Dropped,
}

/// Which provider event is allowed to establish a definitive stream terminal.
/// The compatible mode preserves the existing Anthropic/chat-completions
/// behavior; each stricter mode accepts exactly one provider terminal.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SseTerminalPolicy {
    Compatible,
    AnthropicMessageStop,
    ResponsesCompleted,
}

struct SseScanner {
    inner: BodyDataStream,
    /// Accumulates raw bytes until a full `\n`-terminated line is available.
    pending: BytesMut,
    input_tokens: u64,
    input_observed: bool,
    output_tokens: u64,
    output_observed: bool,
    delivered_output_tokens: u64,
    delivered_output_observed: bool,
    /// Provider output snapshot carried by the last yielded chunk. It becomes
    /// delivered only when the body consumer asks for the following chunk.
    pending_delivered_output: Option<u64>,
    output_observed_in_chunk: bool,
    cache_read: u64,
    cache_read_evidence: CacheReadEvidence,
    cache_creation: u64,
    cache_creation_observed: bool,
    cache_write_split: crate::pricing::CacheWriteSplit,
    terminal_seen: bool,
    provider_incomplete: bool,
    semantic_terminal: SseSemanticTerminal,
    semantic_terminal_at: Option<tokio::time::Instant>,
    /// The recorded `Failed(Other)` came from an `error` event whose machine
    /// code is absent, so a later typed failure may refine it (DEF-2109).
    semantic_terminal_code_absent: bool,
    malformed: bool,
    noncache_malformed: bool,
    served_model: Option<String>,
    req_start_ms: u64,
    /// Elapsed ms to the first polled body chunk; 0 until observed.
    ttfb_ms: u64,
    first_body_observed: bool,
    event: EventKind,
    on_complete: OnUsageEvidence,
    on_codex_rate: Option<OnCodexRate>,
    /// WP-2 step 5: called once with a `fallback_credit_token` a
    /// `message_delta` mints (`delta.stop_details`). Bytes are unchanged.
    on_credit_mint: Option<OnCreditMint>,
    usage_capture: Option<UsageCapture>,
    terminal_policy: SseTerminalPolicy,
    settled: bool,
    consumer_cancelled: Option<bool>,
}

impl SseScanner {
    fn new(
        inner: BodyDataStream,
        req_start_ms: u64,
        on_complete: OnUsageEvidence,
        on_codex_rate: Option<OnCodexRate>,
        usage_capture: Option<UsageCapture>,
        terminal_policy: SseTerminalPolicy,
    ) -> Self {
        Self {
            inner,
            pending: BytesMut::new(),
            input_tokens: 0,
            input_observed: false,
            output_tokens: 0,
            output_observed: false,
            delivered_output_tokens: 0,
            delivered_output_observed: false,
            pending_delivered_output: None,
            output_observed_in_chunk: false,
            cache_read: 0,
            cache_read_evidence: CacheReadEvidence::Unreported,
            cache_creation: 0,
            cache_creation_observed: false,
            cache_write_split: crate::pricing::CacheWriteSplit::Unreported,
            terminal_seen: false,
            provider_incomplete: false,
            semantic_terminal: SseSemanticTerminal::Absent,
            semantic_terminal_at: None,
            semantic_terminal_code_absent: false,
            malformed: false,
            noncache_malformed: false,
            served_model: None,
            req_start_ms,
            ttfb_ms: 0,
            first_body_observed: false,
            event: EventKind::Other,
            on_complete,
            on_codex_rate,
            on_credit_mint: None,
            usage_capture,
            terminal_policy,
            settled: false,
            consumer_cancelled: None,
        }
    }

    /// Fire `on_complete` at most once while preserving both provider usage
    /// truth and the exact way the downstream body owner ended.
    fn settle(&mut self, end: StreamEnd) {
        if self.settled {
            return;
        }
        let clean_eof = matches!(end, StreamEnd::Eof);
        self.consumer_cancelled = Some(matches!(end, StreamEnd::Dropped));
        // SSE normally terminates every data line with `\n`, but a raw JSON
        // fallback (or an imperfect upstream) may end without one. Give the
        // final bytes one parse attempt before publishing usage.
        if !self.pending.is_empty() {
            let raw = self.pending.split();
            let line = raw.strip_suffix(b"\r").unwrap_or(&raw);
            self.consume_line(line);
        }
        if clean_eof && self.output_observed_in_chunk {
            // An EOF poll acknowledges the preceding (possibly newline-less)
            // data chunk just as a next-data poll does.
            self.delivered_output_tokens = self.output_tokens;
            self.delivered_output_observed = self.output_observed;
            self.pending_delivered_output = None;
        }
        self.settled = true;

        let usage = self.usage_snapshot(clean_eof);
        let definitive = self.terminal_seen
            && self.input_observed
            && self.output_observed
            && !self.provider_incomplete
            && !self.malformed;
        let any_usage = self.input_observed
            || self.output_observed
            || self.cache_read_evidence != CacheReadEvidence::Unreported
            || self.cache_creation_observed;
        let completeness = if definitive {
            UsageCompleteness::Definitive
        } else {
            match end {
                StreamEnd::Error => UsageCompleteness::StreamError,
                StreamEnd::Dropped => UsageCompleteness::Dropped,
                StreamEnd::Eof if self.malformed => UsageCompleteness::Malformed,
                StreamEnd::Eof if self.provider_incomplete || any_usage => {
                    UsageCompleteness::Partial
                }
                StreamEnd::Eof => UsageCompleteness::Absent,
            }
        };
        let evidence = UsageEvidence {
            usage,
            completeness,
            semantic_terminal: self.semantic_terminal,
        };
        if let Some(capture) = &self.usage_capture {
            capture.publish(evidence.clone());
        }
        (self.on_complete)(evidence);
    }

    fn usage_snapshot(&self, clean_eof: bool) -> StreamUsage {
        StreamUsage {
            input: self.input_tokens,
            input_observed: self.input_observed,
            output: self.output_tokens,
            output_observed: self.output_observed,
            delivered_output: self.delivered_output_tokens,
            delivered_output_observed: self.delivered_output_observed,
            cache_read: self.cache_read,
            cache_read_evidence: self.cache_read_evidence,
            cache_creation: self.cache_creation,
            cache_creation_observed: self.cache_creation_observed,
            cache_write_split: self.cache_write_split,
            conservative_prompt_observed: self.terminal_seen
                && self.input_observed
                && self.output_observed
                && !self.provider_incomplete
                && !self.noncache_malformed
                && self.cache_read_evidence == CacheReadEvidence::Invalid
                && !self.cache_creation_observed,
            served_model: self.served_model.clone(),
            ttfb_ms: self.ttfb_ms,
            first_body_observed: self.first_body_observed,
            clean_eof,
            consumer_cancelled: self.consumer_cancelled,
            semantic_terminal_at: self.semantic_terminal_at,
        }
    }

    fn record_usage_progress(&self) {
        if let Some(capture) = &self.usage_capture {
            capture.publish(UsageEvidence {
                usage: self.usage_snapshot(false),
                completeness: UsageCompleteness::Partial,
                semantic_terminal: self.semantic_terminal,
            });
        }
    }

    fn record_malformed(&mut self) {
        self.malformed = true;
        self.noncache_malformed = true;
    }

    fn acknowledge_pending_delivery(&mut self) {
        if let Some(output) = self.pending_delivered_output.take() {
            self.delivered_output_tokens = output;
            self.delivered_output_observed = true;
        }
    }

    /// Replace one monotonic provider prompt snapshot atomically. Normalized
    /// uncached/cache-read fields must never be maxed independently.
    fn absorb_prompt_snapshot(&mut self, prompt: PromptUsageComponents) {
        self.malformed |= prompt.malformed;
        self.noncache_malformed |= prompt.malformed && !prompt.cache_only_malformed;
        if prompt.cache_read_evidence == CacheReadEvidence::Invalid {
            self.malformed = true;
        }
        let Some(input) = prompt.input else {
            if let Some(cache_read) = prompt.cache_read {
                self.cache_read = self.cache_read.max(cache_read);
                self.cache_read_evidence = CacheReadEvidence::Observed;
            } else if prompt.cache_read_evidence == CacheReadEvidence::Invalid
                && self.cache_read_evidence != CacheReadEvidence::Observed
            {
                self.cache_read_evidence = CacheReadEvidence::Invalid;
            }
            if let Some(cache_creation) = prompt.cache_creation {
                if cache_creation >= self.cache_creation {
                    self.cache_write_split = prompt.cache_write_split;
                }
                self.cache_creation = self.cache_creation.max(cache_creation);
                self.cache_creation_observed = true;
            }
            return;
        };

        let candidate_cache_read = prompt.cache_read.unwrap_or(0);
        let candidate_cache_creation = prompt.cache_creation.unwrap_or(0);
        let candidate_total = input
            .saturating_add(candidate_cache_read)
            .saturating_add(candidate_cache_creation);
        let current_total = self
            .input_tokens
            .saturating_add(self.cache_read)
            .saturating_add(self.cache_creation);
        let candidate_rank = (
            prompt.cache_read_evidence.rank(),
            u8::from(prompt.cache_creation.is_some()),
        );
        let current_rank = (
            self.cache_read_evidence.rank(),
            u8::from(self.cache_creation_observed),
        );
        if !self.input_observed
            || candidate_total > current_total
            || (candidate_total == current_total && candidate_rank > current_rank)
        {
            self.input_tokens = input;
            self.input_observed = true;
            self.cache_read = candidate_cache_read;
            self.cache_read_evidence = prompt.cache_read_evidence;
            self.cache_creation = candidate_cache_creation;
            self.cache_creation_observed = prompt.cache_creation.is_some();
            self.cache_write_split = prompt.cache_write_split;
        }
    }
    /// Consume every complete line currently buffered in `pending`.
    fn drain_lines(&mut self) {
        while let Some(nl) = self.pending.iter().position(|&b| b == b'\n') {
            let raw = self.pending.split_to(nl + 1);
            // Trim the trailing newline (and optional CR) without copying.
            let line = raw
                .strip_suffix(b"\r\n")
                .or_else(|| raw.strip_suffix(b"\n"))
                .unwrap_or(&raw);
            self.consume_line(line);
        }
    }

    fn consume_line(&mut self, line: &[u8]) {
        if let Some(event_name) = line.strip_prefix(b"event: ") {
            self.event = match event_name {
                b"message_start" => EventKind::AnthropicStart,
                b"message_delta" => EventKind::AnthropicDelta,
                b"message_stop" => EventKind::AnthropicStop,
                _ => EventKind::Other,
            };
        } else if let Some(payload) = line.strip_prefix(b"data: ") {
            if payload == b"[DONE]" {
                if self.terminal_policy == SseTerminalPolicy::Compatible {
                    self.terminal_seen = true;
                }
            } else if let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) {
                self.absorb_data(&v, false);
            } else {
                self.record_malformed();
            }
            // Each data line closes its event scope.
            self.event = EventKind::Other;
        } else if line.first().is_some_and(|byte| matches!(byte, b'{' | b'[')) {
            // Request-side stream intent can override a missing/mislabeled
            // Content-Type. If such an upstream actually returned one raw JSON
            // value, account for it without compromising byte transparency.
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) {
                self.absorb_data(&v, true);
            } else {
                self.record_malformed();
            }
        }
    }

    /// Pull usage / model / rate-limit signals out of one parsed `data:` value.
    fn absorb_data(&mut self, v: &serde_json::Value, raw_json: bool) {
        self.maybe_emit_codex_rate(v);
        let code_absent = v.get("type").and_then(serde_json::Value::as_str) == Some("error")
            && error_event_code(v) == ErrorEventCode::Absent;
        self.record_semantic_terminal(semantic_terminal_from_value(v), code_absent);
        if self.terminal_policy == SseTerminalPolicy::ResponsesCompleted {
            self.absorb_strict_responses_event(v);
            return;
        }
        if self.terminal_policy == SseTerminalPolicy::Compatible {
            self.absorb_responses_usage(v);
            self.maybe_capture_model(v.pointer("/response/model"));
        }

        let payload_type = v.get("type").and_then(|kind| kind.as_str());
        let event = match payload_type {
            Some("message_start") => EventKind::AnthropicStart,
            Some("message_delta") => EventKind::AnthropicDelta,
            Some("message_stop") => EventKind::AnthropicStop,
            _ => self.event,
        };

        match event {
            EventKind::AnthropicStart => {
                // Anthropic message_start carries the prompt token count (the
                // UNCACHED input), the cache-read/creation components (kept
                // separate — A7), and the served model name.
                let usage = &v["message"]["usage"];
                match u64_field(usage, "input_tokens") {
                    NumberField::Value(value) => {
                        if let Some(total) = self.input_tokens.checked_add(value) {
                            self.input_tokens = total;
                            self.input_observed = true;
                        } else {
                            self.record_malformed();
                        }
                    }
                    NumberField::Malformed => self.record_malformed(),
                    NumberField::Missing => {}
                }
                match u64_field(usage, "cache_read_input_tokens") {
                    NumberField::Value(value) => {
                        if let Some(total) = self.cache_read.checked_add(value) {
                            self.cache_read = total;
                            self.cache_read_evidence = CacheReadEvidence::Observed;
                        } else {
                            self.record_malformed();
                            self.cache_read_evidence = CacheReadEvidence::Invalid;
                        }
                    }
                    NumberField::Malformed => {
                        self.record_malformed();
                        self.cache_read_evidence = CacheReadEvidence::Invalid;
                    }
                    NumberField::Missing => {}
                }
                match u64_field(usage, "cache_creation_input_tokens") {
                    NumberField::Value(value) => {
                        if let Some(total) = self.cache_creation.checked_add(value) {
                            self.cache_creation = total;
                            self.cache_creation_observed = true;
                        } else {
                            self.record_malformed();
                        }
                    }
                    NumberField::Malformed => self.record_malformed(),
                    NumberField::Missing => {}
                }
                // The TTL split accumulates with the aggregate it splits
                // (BEY-7208); pricing re-checks that the two agree.
                self.cache_write_split = merge_cache_write_split(
                    self.cache_write_split,
                    cache_write_split_from_usage(usage),
                );
                self.maybe_capture_model(v.pointer("/message/model"));
            }
            EventKind::AnthropicDelta => {
                if self.on_credit_mint.is_some() {
                    if let Some(token) = crate::fallback_credit::minted_token(v) {
                        if let Some(on_credit_mint) = self.on_credit_mint.take() {
                            on_credit_mint(token);
                        }
                    }
                }
                // Anthropic message_delta carries the completion token count
                // as the cumulative total so far, never an increment (CQ-01,
                // VIBE-3151): the largest total seen is the count.
                match u64_field(&v["usage"], "output_tokens") {
                    NumberField::Value(value) => {
                        self.output_tokens = self.output_tokens.max(value);
                        self.output_observed = true;
                        self.output_observed_in_chunk = true;
                    }
                    NumberField::Malformed => self.record_malformed(),
                    NumberField::Missing => {}
                }
            }
            EventKind::AnthropicStop => {
                if matches!(
                    self.terminal_policy,
                    SseTerminalPolicy::Compatible | SseTerminalPolicy::AnthropicMessageStop
                ) {
                    self.terminal_seen = true;
                }
            }
            EventKind::Other => {
                if self.terminal_policy != SseTerminalPolicy::Compatible {
                    return;
                }
                // OpenAI chat-completions streaming has no `event:` lines; a
                // trailing chunk carries usage when include_usage is set. The
                // input/output spellings also cover a raw Responses or
                // Anthropic JSON fallback when request intent selected this
                // scanner despite a wrong response Content-Type.
                if let Some(usage) = v.get("usage").filter(|usage| {
                    // Chat Completions emits null usage on ordinary chunks;
                    // only its trailing usage snapshot carries counts.
                    !(usage.is_null() && v.get("choices").is_some_and(|v| v.is_array()))
                }) {
                    if !usage.is_object() {
                        self.record_malformed();
                    }
                    self.absorb_prompt_snapshot(prompt_usage_components(usage));
                    match first_u64_field(usage, &["output_tokens", "completion_tokens"]) {
                        NumberField::Value(value) => {
                            self.output_tokens = self.output_tokens.max(value);
                            self.output_observed = true;
                            self.output_observed_in_chunk = true;
                        }
                        NumberField::Malformed => self.record_malformed(),
                        NumberField::Missing => {}
                    }
                    if raw_json && self.terminal_policy == SseTerminalPolicy::Compatible {
                        self.terminal_seen = true;
                    }
                }
                self.maybe_capture_model(v.get("model"));
            }
        }
    }

    fn record_semantic_terminal(&mut self, candidate: SseSemanticTerminal, code_absent: bool) {
        // A leading `error` with an absent code defers to a later typed
        // failure; a present unknown or malformed code is a conflict that keeps
        // `Failed(Other)`, as the Codex replay prefix does (DEF-2109). Once a
        // known failure is observed, less-specific events cannot erase it.
        let refines_absent = self.semantic_terminal_code_absent
            && matches!(candidate, SseSemanticTerminal::Failed(_))
            && candidate != SseSemanticTerminal::Failed(ResponseFailureCode::Other);
        if candidate.precedence() > self.semantic_terminal.precedence() || refines_absent {
            self.semantic_terminal = candidate;
            self.semantic_terminal_at = Some(tokio::time::Instant::now());
            self.semantic_terminal_code_absent = code_absent;
        } else if candidate == SseSemanticTerminal::Failed(ResponseFailureCode::Other)
            && !code_absent
        {
            self.semantic_terminal_code_absent = false;
        }
    }

    /// Strict OpenAI Responses settlement treats usage on non-terminal
    /// `response.*` events as provisional evidence. Only the exact provider
    /// terminal can authorize it, and a terminal snapshot replaces every
    /// provisional count so an empty completion cannot inherit stale usage.
    /// Foreign provider events and null intermediate usage are ignored.
    fn absorb_strict_responses_event(&mut self, v: &serde_json::Value) {
        let Some(event_type) = v.get("type").and_then(|kind| kind.as_str()) else {
            return;
        };
        if !event_type.starts_with("response.") {
            return;
        }

        let terminal_snapshot = matches!(
            event_type,
            "response.completed" | "response.incomplete" | "response.failed"
        );
        if terminal_snapshot {
            self.input_tokens = 0;
            self.output_tokens = 0;
            self.cache_read = 0;
            self.cache_creation = 0;
            self.input_observed = false;
            self.output_observed = false;
            self.cache_read_evidence = CacheReadEvidence::Unreported;
            self.cache_creation_observed = false;
            self.cache_write_split = crate::pricing::CacheWriteSplit::Unreported;
            self.served_model = v
                .pointer("/response/model")
                .or_else(|| v.get("model"))
                .and_then(nonempty_str_ref)
                .map(ToOwned::to_owned);
        } else {
            self.maybe_capture_model(v.pointer("/response/model"));
            self.maybe_capture_model(v.get("model"));
        }

        match event_type {
            "response.completed" => {
                self.terminal_seen = true;
            }
            "response.incomplete" | "response.failed" => self.provider_incomplete = true,
            _ => {}
        }
        let usage = v.pointer("/response/usage").or_else(|| v.get("usage"));
        let Some(usage) = usage else { return };
        if usage.is_null() && !terminal_snapshot {
            return;
        }
        if !usage.is_object() {
            self.record_malformed();
            return;
        }
        self.absorb_prompt_snapshot(prompt_usage_components(usage));
        match u64_field(usage, "output_tokens") {
            NumberField::Value(value) => {
                self.output_tokens = if terminal_snapshot {
                    value
                } else {
                    self.output_tokens.max(value)
                };
                self.output_observed = true;
                self.output_observed_in_chunk = true;
            }
            NumberField::Malformed => self.record_malformed(),
            NumberField::Missing => {}
        }
    }

    /// OpenAI Responses SSE: `response.completed`/`incomplete` carry the final
    /// usage under `response.usage` (or top-level `usage` on the terminal
    /// event). These are monotonic snapshots, so take the max seen.
    fn absorb_responses_usage(&mut self, v: &serde_json::Value) {
        match v.get("type").and_then(|kind| kind.as_str()) {
            Some("response.completed") => self.terminal_seen = true,
            Some("response.incomplete" | "response.failed") => self.provider_incomplete = true,
            _ => {}
        }
        let usage = v.get("response").and_then(|r| r.get("usage")).or_else(|| {
            match v.get("type").and_then(|t| t.as_str()) {
                Some("response.completed" | "response.incomplete") => v.get("usage"),
                _ => None,
            }
        });
        let Some(usage) = usage else { return };
        if !usage.is_object() {
            self.record_malformed();
            return;
        }
        self.absorb_prompt_snapshot(prompt_usage_components(usage));
        match u64_field(usage, "output_tokens") {
            NumberField::Value(value) => {
                self.output_tokens = self.output_tokens.max(value);
                self.output_observed = true;
                self.output_observed_in_chunk = true;
            }
            NumberField::Malformed => self.record_malformed(),
            NumberField::Missing => {}
        }
    }

    fn maybe_emit_codex_rate(&mut self, v: &serde_json::Value) {
        let Some(cb) = &self.on_codex_rate else {
            return;
        };
        if v.get("type").and_then(|t| t.as_str()) != Some("codex.rate_limits") {
            return;
        }
        let window = |name: &str, field: &str| {
            v.pointer(&format!("/rate_limits/{name}"))
                .and_then(|w| w.get(field))
        };
        // Absolute reset epoch (seconds). The ChatGPT backend has carried this
        // as `resets_at` (current) and `reset_at` (legacy) for the same field;
        // accept either. The relative `reset_after_seconds` form is retained
        // RAW in its own field: anchoring it here would require a second clock
        // read that could disagree with the consumer's record stamp (D2), so
        // the one consumer wall sample (`codex_stream_rate_limit_info`) does
        // the anchoring instead. This parser makes no clock call.
        let reset_at = |name: &str| -> Option<u64> {
            window(name, "resets_at")
                .and_then(|n| n.as_u64())
                .or_else(|| window(name, "reset_at").and_then(|n| n.as_u64()))
        };
        let reset_after_secs = |name: &str| -> Option<u64> {
            window(name, "reset_after_seconds").and_then(|n| n.as_u64())
        };
        // True rolling-window duration, in seconds. `window_minutes` (current)
        // is minutes; `limit_window_seconds` (legacy) is seconds. This lets the
        // consumer bench an exhausted account on its ACTUAL window instead of
        // assuming primary=5h / secondary=7d and freezing it for days.
        let window_secs = |name: &str| -> Option<u64> {
            window(name, "window_minutes")
                .and_then(|n| n.as_u64())
                .map(|m| m.saturating_mul(60))
                .or_else(|| window(name, "limit_window_seconds").and_then(|n| n.as_u64()))
        };
        cb(CodexRateUpdate {
            primary_used_percent: window("primary", "used_percent").and_then(|n| n.as_f64()),
            primary_reset_at: reset_at("primary"),
            primary_window_secs: window_secs("primary"),
            primary_reset_after_secs: reset_after_secs("primary"),
            secondary_used_percent: window("secondary", "used_percent").and_then(|n| n.as_f64()),
            secondary_reset_at: reset_at("secondary"),
            secondary_window_secs: window_secs("secondary"),
            secondary_reset_after_secs: reset_after_secs("secondary"),
        });
    }

    /// Record the served model the first time we see a non-empty value.
    fn maybe_capture_model(&mut self, candidate: Option<&serde_json::Value>) {
        if self.served_model.is_some() {
            return;
        }
        if let Some(model) = candidate.and_then(nonempty_str_ref) {
            self.served_model = Some(model.to_owned());
        }
    }
}

/// Borrow the value as a non-empty `&str`.
fn nonempty_str_ref(v: &serde_json::Value) -> Option<&str> {
    v.as_str().filter(|s| !s.is_empty())
}

impl Stream for SseScanner {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.settled {
            return Poll::Ready(None);
        }
        // Requesting the next chunk is the downstream consumer's acknowledgement
        // that the preceding chunk was consumed. This is deliberately separate
        // from provider parsing and creates a real divergence on a dropped final
        // usage chunk.
        self.acknowledge_pending_delivery();
        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                if !chunk.is_empty() {
                    self.first_body_observed = true;
                    if self.ttfb_ms == 0 {
                        // First upstream body byte: TTFB. Clamp up to 1ms so a
                        // sub-millisecond first byte still reads as "observed"
                        // (0 is the "unknown" sentinel).
                        self.ttfb_ms = crate::state::now_ms_pub()
                            .saturating_sub(self.req_start_ms)
                            .max(1);
                    }
                    self.output_observed_in_chunk = false;
                    self.pending.extend_from_slice(&chunk);
                    self.drain_lines();
                    self.record_usage_progress();
                    if self.output_observed_in_chunk {
                        self.pending_delivered_output = Some(self.output_tokens);
                    }
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(e))) => {
                self.settle(StreamEnd::Error);
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                self.settle(StreamEnd::Eof);
                Poll::Ready(None)
            }
        }
    }
}

impl Drop for SseScanner {
    /// A client disconnect drops the response body before end-of-stream, which
    /// would otherwise skip `on_complete` — leaking any budget reservation and
    /// losing the usage counted so far. Publish it explicitly as dropped unless
    /// a definitive terminal had already arrived.
    fn drop(&mut self) {
        self.settle(StreamEnd::Dropped);
    }
}

#[rustfmt::skip]
#[cfg(test)] #[path = "quota/tap_parity_tests.rs"] mod tap_parity_tests;
#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn codex_capacity_error_events_preserve_typed_failure() {
        for (code, expected) in [
            (
                "server_is_overloaded",
                ResponseFailureCode::ServerIsOverloaded,
            ),
            ("slow_down", ResponseFailureCode::SlowDown),
            ("server_error", ResponseFailureCode::ServerError),
        ] {
            let nested = serde_json::json!({"type":"error","error":{"code":code}}).to_string();
            let flat = serde_json::json!({"type":"error","code":code}).to_string();
            let terminal = serde_json::json!({"type":"response.failed","response":{
                "status":"failed","error":{"code":code}
            }})
            .to_string();
            for events in [
                vec![nested.as_str()],
                vec![flat.as_str()],
                vec![nested.as_str(), terminal.as_str()],
                vec![
                    terminal.as_str(),
                    r#"{"type":"error","error":{"code":"unknown_failure"}}"#,
                ],
            ] {
                let evidence = scan_evidence(sse_fixture(&events)).await;
                assert_eq!(
                    evidence.semantic_terminal,
                    SseSemanticTerminal::Failed(expected),
                    "{events:?}"
                );
                assert!(evidence.usage.clean_eof);
                assert_eq!(evidence.usage.output, 0);
            }
        }
        for event in [
            r#"{"type":"error","error":{"code":"invalid_request","message":"server_is_overloaded"}}"#,
            r#"{"type":"error","error":{"code":null}}"#,
        ] {
            let evidence = scan_evidence(sse_fixture(&[event])).await;
            assert_eq!(
                evidence.semantic_terminal,
                SseSemanticTerminal::Failed(ResponseFailureCode::Other)
            );
        }
    }

    /// DEF-2109: a present unknown or malformed leading code is a conflict, so
    /// a later typed terminal cannot refine it into an account bench. The Codex
    /// replay prefix commits the same streams without replay.
    #[tokio::test]
    async fn codex_present_unknown_leading_error_refuses_typed_refinement() {
        for code in ["server_is_overloaded", "slow_down", "server_error"] {
            let terminal = serde_json::json!({"type":"response.failed","response":{
                "status":"failed","error":{"code":code}
            }})
            .to_string();
            for leading in [
                vec![r#"{"type":"error","error":{"code":"unknown_failure"}}"#],
                vec![r#"{"type":"error","error":"boom"}"#],
                vec![r#"{"type":"error","code":42}"#],
                vec![
                    r#"{"type":"error","error":{"code":null}}"#,
                    r#"{"type":"error","error":{"code":"unknown_failure"}}"#,
                ],
            ] {
                let events = [leading, vec![terminal.as_str()]].concat();
                let evidence = scan_evidence(sse_fixture(&events)).await;
                assert_eq!(
                    evidence.semantic_terminal,
                    SseSemanticTerminal::Failed(ResponseFailureCode::Other),
                    "{events:?}"
                );
                assert!(evidence.usage.clean_eof);
            }
        }
    }

    /// DEF-2109: a leading `error` whose machine code is absent (missing or
    /// `null`) is neutral; the later typed terminal decides. Standalone, the
    /// same event keeps the generic `Failed(Other)` (Anthropic shapes too).
    #[tokio::test]
    async fn codex_absent_code_leading_error_defers_to_typed_terminal() {
        let absent = [
            r#"{"type":"error","error":{"code":null}}"#,
            r#"{"type":"error","error":{"message":"x"}}"#,
            r#"{"type":"error"}"#,
        ];
        for (code, expected) in [
            (
                "server_is_overloaded",
                ResponseFailureCode::ServerIsOverloaded,
            ),
            ("slow_down", ResponseFailureCode::SlowDown),
            ("server_error", ResponseFailureCode::ServerError),
        ] {
            let terminal = serde_json::json!({"type":"response.failed","response":{
                "status":"failed","error":{"code":code}
            }})
            .to_string();
            for leading in absent {
                let events = [leading, terminal.as_str()];
                let evidence = scan_evidence(sse_fixture(&events)).await;
                assert_eq!(
                    evidence.semantic_terminal,
                    SseSemanticTerminal::Failed(expected),
                    "{events:?}"
                );
                assert!(evidence.usage.clean_eof);
                assert_eq!(evidence.usage.output, 0);
            }
        }
        for leading in absent {
            let evidence = scan_evidence(sse_fixture(&[leading])).await;
            assert_eq!(
                evidence.semantic_terminal,
                SseSemanticTerminal::Failed(ResponseFailureCode::Other),
                "{leading}"
            );
        }
    }

    #[tokio::test]
    async fn optional_cache_corruption_preserves_only_conservative_native_counts() {
        let cases = [
            (
                r#"{"prompt_tokens":100,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":101}}"#,
                true,
            ),
            (
                r#"{"prompt_tokens":100,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":"bad"}}"#,
                true,
            ),
            (
                r#"{"prompt_tokens":100,"completion_tokens":"bad","prompt_tokens_details":{"cached_tokens":101}}"#,
                false,
            ),
            (
                r#"{"prompt_tokens":"bad","completion_tokens":20,"prompt_tokens_details":{"cached_tokens":101}}"#,
                false,
            ),
            (
                r#"{"prompt_tokens":100,"completion_tokens":20,"cache_creation_input_tokens":"bad","prompt_tokens_details":{"cached_tokens":101}}"#,
                false,
            ),
        ];
        for (usage, priceable) in cases {
            let body =
                format!("{{\"choices\":[{{\"finish_reason\":\"stop\"}}],\"usage\":{usage}}}");
            let json = extract_usage_evidence_from_json(body.as_bytes());
            assert_eq!(json.completeness, UsageCompleteness::Malformed);
            assert_eq!(json.usage.conservative_prompt_observed, priceable);
            let stream = format!("data: {{\"choices\":[{{\"delta\":{{}}}}],\"usage\":null}}\n\ndata: {body}\n\ndata: [DONE]\n\n");
            let sse = scan_evidence(Body::from(stream)).await;
            assert_eq!(sse.completeness, UsageCompleteness::Malformed);
            assert_eq!(sse.usage.conservative_prompt_observed, priceable);
        }
        let corrupted = scan_evidence(Body::from(
            "data: {invalid-json}\n\ndata: {\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":101}}}\n\ndata: [DONE]\n\n",
        )).await;
        assert!(!corrupted.usage.conservative_prompt_observed);
        let incomplete = extract_responses_usage_evidence_from_json(
            br#"{"type":"response.incomplete","response":{"usage":{"input_tokens":100,"output_tokens":20,"input_tokens_details":{"cached_tokens":101}}}}"#,
        );
        assert!(!incomplete.usage.conservative_prompt_observed);
        let foreign = extract_responses_usage_evidence_from_json(
            br#"{"type":"message","usage":{"input_tokens":100,"output_tokens":20,"input_tokens_details":{"cached_tokens":101}}}"#,
        );
        assert!(!foreign.usage.conservative_prompt_observed);
    }

    #[tokio::test]
    async fn native_codex_null_startup_usage_does_not_poison_terminal() {
        let seen = Arc::new(std::sync::Mutex::new(None));
        let out = seen.clone();
        let body = sse_fixture(&[
            r#"{"type":"response.created","response":{"usage":null}}"#,
            r#"{"type":"response.in_progress","response":{"usage":null}}"#,
            r#"{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":20,"output_tokens":3,"input_tokens_details":{"cached_tokens":5}}}}"#,
        ]);
        drain_body(wrap_streaming_body_with_codex_rates_and_usage_evidence(
            body,
            crate::state::now_ms_pub(),
            Arc::new(move |e| *out.lock().unwrap() = Some(e)),
            Arc::new(|_| {}),
        ))
        .await;
        let e = seen.lock().unwrap().take().unwrap();
        assert_eq!(e.completeness, UsageCompleteness::Definitive);
        assert_eq!(e.semantic_terminal, SseSemanticTerminal::Completed);
        assert_eq!(
            (e.usage.input, e.usage.cache_read, e.usage.output),
            (15, 5, 3)
        );
    }
    #[tokio::test]
    async fn native_codex_terminal_cancellation_and_negative_usage_stay_distinct() {
        use futures_util::StreamExt;
        for (terminal, expected) in [
            (
                r#"{"type":"response.completed","response":{"usage":null}}"#,
                UsageCompleteness::Malformed,
            ),
            (
                r#"{"type":"response.completed","response":{"usage":{"input_tokens":2,"output_tokens":"bad"}}}"#,
                UsageCompleteness::Malformed,
            ),
            (
                r#"{"type":"response.incomplete","response":{"usage":{"input_tokens":2,"output_tokens":1}}}"#,
                UsageCompleteness::Partial,
            ),
            (
                r#"{"type":"response.failed","response":{"error":{"code":"server_error"}}}"#,
                UsageCompleteness::Partial,
            ),
            (
                r#"{"type":"response.created","response":{"usage":null}}"#,
                UsageCompleteness::Absent,
            ),
        ] {
            let seen = Arc::new(Mutex::new(None));
            let sink = seen.clone();
            let response = wrap_streaming_body_with_codex_rates_and_usage_evidence(
                sse_fixture(&[terminal]),
                0,
                Arc::new(move |e| *sink.lock().unwrap() = Some(e)),
                Arc::new(|_| {}),
            );
            drain_body(response).await;
            assert_eq!(
                seen.lock().unwrap().as_ref().unwrap().completeness,
                expected
            );
        }
        let seen = Arc::new(Mutex::new(None));
        let sink = seen.clone();
        let response = wrap_streaming_body_with_codex_rates_and_usage_evidence(
            sse_fixture(&[
                r#"{"type":"response.created","response":{"usage":null}}"#,
                r#"{"type":"response.completed","response":{"usage":{"input_tokens":2,"output_tokens":1}}}"#,
            ]),
            0,
            Arc::new(move |e| *sink.lock().unwrap() = Some(e)),
            Arc::new(|_| {}),
        );
        let mut stream = response.into_data_stream();
        assert!(stream.next().await.unwrap().is_ok());
        drop(stream);
        let evidence = seen.lock().unwrap().take().unwrap();
        assert_eq!(evidence.semantic_terminal, SseSemanticTerminal::Completed);
        assert_eq!(evidence.completeness, UsageCompleteness::Definitive);
        assert_eq!(evidence.usage.consumer_cancelled, Some(true));
        assert!(!evidence.usage.clean_eof);
        assert!(evidence.usage.semantic_terminal_at.is_some());
    }

    /// FLE-438: a model-level failure never benches the physical account.
    #[test]
    fn only_account_scoped_rate_refusals_bench_the_physical_account() {
        use ResponseFailureCode::{
            CreditBalanceExhausted, FlexUnavailable, ModelNotFound, Other,
            PolicyCapacityUnavailable, RateLimitExceeded, ServerError, ServerIsOverloaded,
            SlowDown,
        };
        for code in [SlowDown, RateLimitExceeded] {
            assert!(code.benches_account(), "{code:?}");
            assert!(code.is_capacity(), "{code:?} still feeds the refusal rate");
        }
        for code in [
            ServerIsOverloaded,
            ServerError,
            PolicyCapacityUnavailable,
            ModelNotFound,
            CreditBalanceExhausted,
            FlexUnavailable,
            Other,
        ] {
            assert!(!code.benches_account(), "{code:?}");
        }
    }

    #[test]
    fn server_error_response_failed_code_is_typed_retryable_and_not_overload() {
        let ev = serde_json::json!({
            "type": "response.failed",
            "response": {"status": "failed", "error": {"code": "server_error"}}
        });
        assert_eq!(
            semantic_terminal_from_value(&ev),
            SseSemanticTerminal::Failed(ResponseFailureCode::ServerError)
        );
        assert_eq!(ResponseFailureCode::ServerError.as_str(), "server_error");
        // A backend-wide server_error must NOT bench the account like an overload.
        assert!(!ResponseFailureCode::ServerError.is_overload());
        assert!(ResponseFailureCode::ServerIsOverloaded.is_overload());
    }

    /// BEY-7181: the Codex 0.166.0 codes are typed in every carrier (nested
    /// and flat `error` events, `response.failed`) and keep capacity, model,
    /// billing and policy outcomes separate. Only capacity is a replay
    /// candidate; only an account-scoped rate refusal benches like overload.
    #[tokio::test]
    async fn codex_0166_failure_codes_are_typed_and_classed_separately() {
        let expected = [
            (
                "rate_limit_exceeded",
                ResponseFailureCode::RateLimitExceeded,
                FailureClass::Capacity,
                true,
            ),
            (
                "policy_capacity_unavailable",
                ResponseFailureCode::PolicyCapacityUnavailable,
                FailureClass::Capacity,
                false,
            ),
            (
                "model_not_found",
                ResponseFailureCode::ModelNotFound,
                FailureClass::Model,
                false,
            ),
            (
                "credit_balance_exhausted",
                ResponseFailureCode::CreditBalanceExhausted,
                FailureClass::Billing,
                false,
            ),
            (
                "flex_unavailable",
                ResponseFailureCode::FlexUnavailable,
                FailureClass::Policy,
                false,
            ),
        ];
        for (code, typed, class, overload) in expected {
            assert_eq!(ResponseFailureCode::from_code(code), Some(typed));
            assert_eq!(typed.as_str(), code);
            assert_eq!(typed.class(), class, "{code}");
            assert_eq!(typed.is_overload(), overload, "{code}");
            assert_eq!(typed.is_capacity(), class == FailureClass::Capacity);
            assert_eq!(typed.is_replay_candidate(), class == FailureClass::Capacity);
            let nested = serde_json::json!({"type":"error","error":{"code":code}}).to_string();
            let flat = serde_json::json!({"type":"error","code":code}).to_string();
            let terminal = serde_json::json!({"type":"response.failed","response":{
                "status":"failed","error":{"code":code}
            }})
            .to_string();
            for events in [
                vec![nested.as_str()],
                vec![flat.as_str()],
                vec![terminal.as_str()],
            ] {
                let evidence = scan_evidence(sse_fixture(&events)).await;
                assert_eq!(
                    evidence.semantic_terminal,
                    SseSemanticTerminal::Failed(typed),
                    "{events:?}"
                );
            }
        }
        // Message text never types a failure, and the generic fallback stays
        // unclassified, non-capacity and non-replayable.
        assert_eq!(ResponseFailureCode::from_code("Model_Not_Found"), None);
        assert_eq!(ResponseFailureCode::from_code("insufficient_quota"), None);
        assert_eq!(
            ResponseFailureCode::Other.class(),
            FailureClass::Unclassified
        );
        assert!(!ResponseFailureCode::Other.is_replay_candidate());
        for typed in ResponseFailureCode::TYPED {
            assert_eq!(ResponseFailureCode::from_code(typed.as_str()), Some(typed));
        }
    }

    /// The persisted request-log spelling stays decodable by a rollback
    /// binary: predecessor codes keep their names, every newer code persists
    /// as `other`, and this binary still reads the newer spellings.
    #[test]
    fn response_failure_code_persists_rollback_safe_spellings() {
        for (code, persisted) in [
            (
                ResponseFailureCode::ServerIsOverloaded,
                "server_is_overloaded",
            ),
            (ResponseFailureCode::SlowDown, "slow_down"),
            (ResponseFailureCode::ServerError, "server_error"),
            (ResponseFailureCode::Other, "other"),
            (ResponseFailureCode::RateLimitExceeded, "other"),
            (ResponseFailureCode::PolicyCapacityUnavailable, "other"),
            (ResponseFailureCode::ModelNotFound, "other"),
            (ResponseFailureCode::CreditBalanceExhausted, "other"),
            (ResponseFailureCode::FlexUnavailable, "other"),
        ] {
            assert_eq!(
                serde_json::to_value(code).unwrap(),
                serde_json::json!(persisted)
            );
        }
        assert_eq!(
            serde_json::to_value(SseSemanticTerminal::Failed(
                ResponseFailureCode::ModelNotFound
            ))
            .unwrap(),
            serde_json::json!({"failed":"other"})
        );
        for typed in ResponseFailureCode::TYPED {
            let decoded: ResponseFailureCode =
                serde_json::from_value(serde_json::json!(typed.as_str())).unwrap();
            assert_eq!(decoded, typed);
        }
        let legacy: SseSemanticTerminal =
            serde_json::from_value(serde_json::json!({"failed":"other"})).unwrap();
        assert_eq!(
            legacy,
            SseSemanticTerminal::Failed(ResponseFailureCode::Other)
        );
    }
    use super::*;
    use std::sync::Mutex;

    /// Build an SSE body from `data:` JSON lines, prepending the `event:` line
    /// derived from each payload's `type` so the scanner keys the Anthropic
    /// message_start/message_delta branches.
    fn sse_fixture(data_lines: &[&str]) -> Body {
        let mut s = String::new();
        for d in data_lines {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(d) {
                if let Some(t) = v.get("type").and_then(|t| t.as_str()) {
                    s.push_str(&format!("event: {t}\n"));
                }
            }
            s.push_str(&format!("data: {d}\n\n"));
        }
        Body::from(s)
    }

    /// Fully drain a wrapped body so the scanner reaches EOF and settles.
    async fn drain_body(body: Body) {
        let _ = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    }

    async fn scan_evidence(body: Body) -> UsageEvidence {
        let seen = Arc::new(Mutex::new(None));
        let seen_out = seen.clone();
        let wrapped = wrap_streaming_body_with_usage_evidence(
            body,
            crate::state::now_ms_pub(),
            Arc::new(move |evidence| *seen_out.lock().unwrap() = Some(evidence)),
        );
        let _ = axum::body::to_bytes(wrapped, usize::MAX).await;
        let evidence = seen
            .lock()
            .unwrap()
            .clone()
            .expect("scanner must publish exactly one terminal evidence value");
        evidence
    }

    async fn scan_responses_evidence(body: Body) -> UsageEvidence {
        let seen = Arc::new(Mutex::new(None));
        let seen_out = seen.clone();
        let wrapped = wrap_responses_streaming_body_with_usage_evidence(
            body,
            crate::state::now_ms_pub(),
            Arc::new(move |evidence| *seen_out.lock().unwrap() = Some(evidence)),
        );
        let _ = axum::body::to_bytes(wrapped, usize::MAX).await;
        let evidence = seen
            .lock()
            .unwrap()
            .clone()
            .expect("Responses scanner must publish exactly one terminal evidence value");
        evidence
    }

    async fn scan_anthropic_evidence(body: Body) -> UsageEvidence {
        let seen = Arc::new(Mutex::new(None));
        let seen_out = seen.clone();
        let wrapped = wrap_anthropic_streaming_body_with_usage_evidence(
            body,
            crate::state::now_ms_pub(),
            Arc::new(move |evidence| *seen_out.lock().unwrap() = Some(evidence)),
        );
        let _ = axum::body::to_bytes(wrapped, usize::MAX).await;
        let evidence = seen
            .lock()
            .unwrap()
            .clone()
            .expect("Anthropic scanner must publish exactly one terminal evidence value");
        evidence
    }

    /// WP-2 step 5 (BEY-7180): the credit-mint wrapper reports a token
    /// minted on a `message_delta` exactly once, relays the bytes unchanged
    /// and publishes the same usage evidence as the plain Anthropic wrapper.
    #[tokio::test]
    async fn credit_mint_wrapper_reports_once_and_keeps_bytes_and_usage() {
        let raw = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":5}}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\",\"stop_details\":{\"fallback_credit_token\":\"fct-fixture\"}},\"usage\":{\"output_tokens\":2}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_details\":{\"fallback_credit_token\":\"fct-second\"}},\"usage\":{\"output_tokens\":0}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        let minted = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let minted_out = minted.clone();
        let seen = Arc::new(std::sync::Mutex::new(None));
        let seen_out = seen.clone();
        let wrapped = wrap_anthropic_streaming_body_with_usage_evidence_and_credit_mint(
            Body::from(raw),
            crate::state::now_ms_pub(),
            Arc::new(move |evidence| *seen_out.lock().unwrap() = Some(evidence)),
            Arc::new(move |token: &str| minted_out.lock().unwrap().push(token.to_owned())),
        );
        let bytes = axum::body::to_bytes(wrapped, usize::MAX).await.unwrap();
        assert_eq!(bytes.as_ref(), raw.as_bytes());
        assert_eq!(minted.lock().unwrap().as_slice(), ["fct-fixture"]);
        let with_credit: UsageEvidence = seen
            .lock()
            .unwrap()
            .clone()
            .expect("the credit wrapper still settles exactly once");
        let plain = scan_anthropic_evidence(Body::from(raw)).await;
        assert_eq!(
            (
                with_credit.usage.input,
                with_credit.usage.output,
                with_credit.completeness
            ),
            (plain.usage.input, plain.usage.output, plain.completeness)
        );
    }

    #[test]
    fn non_streaming_usage_completeness_distinguishes_zero_absent_partial_and_malformed() {
        let zero = extract_usage_evidence_from_json(
            br#"{"model":"claude-sonnet-5","usage":{"input_tokens":0,"output_tokens":0}}"#,
        );
        assert_eq!(zero.completeness, UsageCompleteness::Definitive);
        assert_eq!((zero.usage.input, zero.usage.output), (0, 0));
        assert!(
            zero.definitive().is_some(),
            "explicit provider zero is final"
        );

        let absent = extract_usage_evidence_from_json(br#"{"model":"claude-sonnet-5"}"#);
        assert_eq!(absent.completeness, UsageCompleteness::Absent);
        assert!(absent.definitive().is_none());

        let partial = extract_usage_evidence_from_json(br#"{"usage":{"input_tokens":7}}"#);
        assert_eq!(partial.completeness, UsageCompleteness::Partial);
        assert_eq!((partial.usage.input, partial.usage.output), (7, 0));

        let malformed = extract_usage_evidence_from_json(
            br#"{"usage":{"input_tokens":"seven","output_tokens":2}}"#,
        );
        assert_eq!(malformed.completeness, UsageCompleteness::Malformed);
        assert_eq!((malformed.usage.input, malformed.usage.output), (0, 2));

        let invalid_json = extract_usage_evidence_from_json(b"not json");
        assert_eq!(invalid_json.completeness, UsageCompleteness::Malformed);
    }

    #[test]
    fn reserved_nonstream_anthropic_requires_exact_message_terminal() {
        let completed = extract_anthropic_message_usage_evidence_from_json(
            br#"{"type":"message","model":"claude-sonnet-5","usage":{"input_tokens":2,"cache_read_input_tokens":3,"cache_creation_input_tokens":4,"output_tokens":5}}"#,
        );
        assert_eq!(completed.completeness, UsageCompleteness::Definitive);
        assert_eq!(completed.semantic_terminal, SseSemanticTerminal::Completed);
        assert_eq!(
            (
                completed.usage.input,
                completed.usage.cache_read,
                completed.usage.cache_creation,
                completed.usage.output
            ),
            (2, 3, 4, 5)
        );

        let foreign = br#"{"type":"response.completed","model":"claude-sonnet-5","usage":{"input_tokens":2,"cache_read_input_tokens":3,"cache_creation_input_tokens":4,"output_tokens":5}}"#;
        let compatible = extract_usage_evidence_from_json(foreign);
        assert_eq!(
            compatible.completeness,
            UsageCompleteness::Definitive,
            "control: the provider-generic parser accepts the hostile foreign shape"
        );
        let strict = extract_anthropic_message_usage_evidence_from_json(foreign);
        assert_eq!(strict.completeness, UsageCompleteness::Partial);
        assert_eq!(strict.semantic_terminal, SseSemanticTerminal::Absent);
        assert!(strict.definitive().is_none());

        let foreign_shapes: &[&[u8]] = &[
            br#"{"model":"claude-sonnet-5","usage":{"input_tokens":2,"output_tokens":5}}"#,
            br#"{"type":"content_block_delta","model":"claude-sonnet-5","usage":{"input_tokens":2,"output_tokens":5}}"#,
        ];
        for &foreign in foreign_shapes {
            let evidence = extract_anthropic_message_usage_evidence_from_json(foreign);
            assert_eq!(evidence.completeness, UsageCompleteness::Partial);
            assert!(evidence.definitive().is_none());
        }

        let missing_output = extract_anthropic_message_usage_evidence_from_json(
            br#"{"type":"message","usage":{"input_tokens":2}}"#,
        );
        assert_eq!(missing_output.completeness, UsageCompleteness::Partial);
        assert_eq!(
            missing_output.semantic_terminal,
            SseSemanticTerminal::Completed
        );
        let malformed = extract_anthropic_message_usage_evidence_from_json(
            br#"{"type":"message","usage":{"input_tokens":"two","output_tokens":5}}"#,
        );
        assert_eq!(malformed.completeness, UsageCompleteness::Malformed);
        assert_eq!(malformed.semantic_terminal, SseSemanticTerminal::Completed);
    }

    #[test]
    fn non_streaming_responses_requires_a_completed_terminal() {
        let completed = extract_responses_usage_evidence_from_json(
            br#"{"type":"response.completed","response":{"model":"gpt-5.4","usage":{"input_tokens":10,"input_tokens_details":{"cached_tokens":4},"output_tokens":0}}}"#,
        );
        assert_eq!(completed.completeness, UsageCompleteness::Definitive);
        assert_eq!(completed.semantic_terminal, SseSemanticTerminal::Completed);
        assert_eq!(
            (
                completed.usage.input,
                completed.usage.cache_read,
                completed.usage.output
            ),
            (6, 4, 0),
            "Responses total input must be split into uncached and cached price classes"
        );

        let impossible_cache = extract_responses_usage_evidence_from_json(
            br#"{"type":"response.completed","response":{"model":"gpt-5.4","usage":{"input_tokens":3,"input_tokens_details":{"cached_tokens":4},"output_tokens":1}}}"#,
        );
        assert_eq!(
            impossible_cache.completeness,
            UsageCompleteness::Malformed,
            "cached input above total input must remain provisional"
        );

        let incomplete = extract_responses_usage_evidence_from_json(
            br#"{"type":"response.incomplete","response":{"model":"gpt-5.4","usage":{"input_tokens":4,"output_tokens":2}}}"#,
        );
        assert_eq!(incomplete.completeness, UsageCompleteness::Partial);
        assert_eq!((incomplete.usage.input, incomplete.usage.output), (4, 2));
    }

    #[test]
    fn reserved_nonstream_responses_requires_exact_completed_object_status() {
        let ordinary_incomplete =
            br#"{"object":"response","status":"incomplete","model":"gpt-5.4","usage":{"input_tokens":9,"output_tokens":2}}"#;
        let compatible = extract_usage_evidence_from_json(ordinary_incomplete);
        assert_eq!(
            compatible.completeness,
            UsageCompleteness::Definitive,
            "control: the provider-generic extractor intentionally accepts this usage shape"
        );
        let strict = extract_responses_usage_evidence_from_json(ordinary_incomplete);
        assert_eq!(strict.completeness, UsageCompleteness::Partial);
        assert_eq!(strict.semantic_terminal, SseSemanticTerminal::Incomplete);
        assert_eq!((strict.usage.input, strict.usage.output), (9, 2));
        assert!(strict.definitive().is_none());

        let completed = extract_responses_usage_evidence_from_json(
            br#"{"object":"response","status":"completed","model":"gpt-5.4","usage":{"input_tokens":9,"output_tokens":2}}"#,
        );
        assert_eq!(completed.completeness, UsageCompleteness::Definitive);
        assert_eq!(completed.semantic_terminal, SseSemanticTerminal::Completed);

        let failed = extract_responses_usage_evidence_from_json(
            br#"{"object":"response","status":"failed","error":{"code":"slow_down","message":"not retained"}}"#,
        );
        assert_eq!(failed.completeness, UsageCompleteness::Partial);
        assert_eq!(
            failed.semantic_terminal,
            SseSemanticTerminal::Failed(ResponseFailureCode::SlowDown)
        );

        for status in ["failed", "cancelled", "in_progress", "queued", "unknown"] {
            let body = format!(
                r#"{{"object":"response","status":"{status}","usage":{{"input_tokens":9,"output_tokens":2}}}}"#
            );
            let evidence = extract_responses_usage_evidence_from_json(body.as_bytes());
            assert_eq!(
                evidence.completeness,
                UsageCompleteness::Partial,
                "ordinary Responses status {status} must not authorize final usage"
            );
            assert!(evidence.definitive().is_none());
        }

        let missing_status: &[u8] =
            br#"{"object":"response","usage":{"input_tokens":9,"output_tokens":2}}"#;
        let wrong_object: &[u8] =
            br#"{"object":"not-a-response","status":"completed","usage":{"input_tokens":9,"output_tokens":2}}"#;
        for body in [missing_status, wrong_object] {
            let evidence = extract_responses_usage_evidence_from_json(body);
            assert_eq!(evidence.completeness, UsageCompleteness::Partial);
            assert!(evidence.definitive().is_none());
        }
    }

    #[tokio::test]
    async fn streaming_usage_is_definitive_only_after_provider_terminal() {
        // Corpus: anthropic/sse-usage-zero.json — EXPLICIT zero with a clean
        // terminal is Definitive (observed-zero, distinct from omitted).
        let complete = scan_evidence(Body::from(include_str!(
            "../tests/fixtures/provider/anthropic/sse-usage-zero.sse"
        )))
        .await;
        assert_eq!(complete.completeness, UsageCompleteness::Definitive);
        assert_eq!((complete.usage.input, complete.usage.output), (0, 0));

        let missing_terminal = scan_evidence(sse_fixture(&[
            r#"{"type":"message_start","message":{"usage":{"input_tokens":3}}}"#,
            r#"{"type":"message_delta","usage":{"output_tokens":1}}"#,
        ]))
        .await;
        assert_eq!(missing_terminal.completeness, UsageCompleteness::Partial);
        assert_eq!(
            (missing_terminal.usage.input, missing_terminal.usage.output),
            (3, 1)
        );

        let incomplete = scan_evidence(sse_fixture(&[
            r#"{"type":"response.incomplete","response":{"usage":{"input_tokens":8,"output_tokens":5}}}"#,
        ]))
        .await;
        assert_eq!(incomplete.completeness, UsageCompleteness::Partial);

        // Corpus: codex/sse-usage-omitted.json — usage OMITTED entirely stays
        // Absent, never a numeric zero (§3.1.13).
        let absent = scan_evidence(Body::from(include_str!(
            "../tests/fixtures/provider/codex/sse-usage-omitted.sse"
        )))
        .await;
        assert_eq!(absent.completeness, UsageCompleteness::Absent);

        let malformed = scan_evidence(Body::from("data: {not-json}\n\n")).await;
        assert_eq!(malformed.completeness, UsageCompleteness::Malformed);
    }

    #[tokio::test]
    async fn responses_failed_terminal_is_typed_and_never_becomes_clean_eof_success() {
        // Corpus: codex/sse-response-failed-*.json — the two provider overload
        // machine codes as full captured-shape streams.
        for (fixture, expected) in [
            (
                include_str!(
                    "../tests/fixtures/provider/codex/sse-response-failed-server-is-overloaded.sse"
                ),
                ResponseFailureCode::ServerIsOverloaded,
            ),
            (
                include_str!("../tests/fixtures/provider/codex/sse-response-failed-slow-down.sse"),
                ResponseFailureCode::SlowDown,
            ),
        ] {
            let evidence = scan_evidence(Body::from(fixture)).await;
            assert!(evidence.usage.clean_eof, "the transport ended cleanly");
            assert_eq!(
                evidence.semantic_terminal,
                SseSemanticTerminal::Failed(expected)
            );
            assert!(evidence.semantic_terminal.is_overload());
            assert_eq!(evidence.completeness, UsageCompleteness::Partial);
            assert!(evidence.definitive().is_none());
        }

        let wrong_path = scan_evidence(sse_fixture(&[
            r#"{"type":"response.failed","error":{"code":"server_is_overloaded"},"response":{"status":"failed"}}"#,
        ]))
        .await;
        assert_eq!(
            wrong_path.semantic_terminal,
            SseSemanticTerminal::Failed(ResponseFailureCode::Other),
            "only /response/error/code is provider machine authority"
        );

        let completed = scan_evidence(sse_fixture(&[
            r#"{"type":"response.completed","response":{"usage":{"input_tokens":7,"output_tokens":3}}}"#,
        ]))
        .await;
        assert_eq!(completed.semantic_terminal, SseSemanticTerminal::Completed);
        assert_eq!(completed.completeness, UsageCompleteness::Definitive);
    }

    #[tokio::test]
    async fn reserved_responses_requires_completed_not_usage_plus_done() {
        let usage_then_done = || {
            sse_fixture(&[
                r#"{"type":"response.output_text.done","usage":{"input_tokens":7,"output_tokens":3}}"#,
                "[DONE]",
            ])
        };

        // Control: this exact fixture is definitive under the historical
        // chat-completions-compatible policy. The strict assertion below would
        // therefore go red if the reserved call site accidentally selected the
        // generic scanner again.
        let compatible = scan_evidence(usage_then_done()).await;
        assert_eq!(compatible.completeness, UsageCompleteness::Definitive);

        let reserved = scan_responses_evidence(usage_then_done()).await;
        assert_eq!(reserved.completeness, UsageCompleteness::Partial);
        assert_eq!((reserved.usage.input, reserved.usage.output), (7, 3));
        assert!(reserved.definitive().is_none());

        let completed = scan_responses_evidence(sse_fixture(&[
            r#"{"type":"response.completed","response":{"model":"gpt-5.4","usage":{"input_tokens":7,"output_tokens":3}}}"#,
        ]))
        .await;
        assert_eq!(completed.completeness, UsageCompleteness::Definitive);
        assert_eq!((completed.usage.input, completed.usage.output), (7, 3));

        let incomplete = scan_responses_evidence(sse_fixture(&[
            r#"{"type":"response.incomplete","response":{"model":"gpt-5.4","usage":{"input_tokens":7,"output_tokens":3}}}"#,
        ]))
        .await;
        assert_eq!(incomplete.completeness, UsageCompleteness::Partial);
        assert_eq!((incomplete.usage.input, incomplete.usage.output), (7, 3));
        assert!(incomplete.definitive().is_none());

        let anthropic_terminal = scan_responses_evidence(sse_fixture(&[
            r#"{"type":"message_start","message":{"usage":{"input_tokens":7}}}"#,
            r#"{"type":"message_delta","usage":{"output_tokens":3}}"#,
            r#"{"type":"message_stop"}"#,
        ]))
        .await;
        assert_eq!(anthropic_terminal.completeness, UsageCompleteness::Absent);
        assert_eq!(
            (
                anthropic_terminal.usage.input,
                anthropic_terminal.usage.output
            ),
            (0, 0),
            "foreign Anthropic events must not contribute Responses usage"
        );
    }

    #[tokio::test]
    async fn reserved_responses_ignores_nonterminal_null_before_valid_completed() {
        let evidence = scan_responses_evidence(sse_fixture(&[
            r#"{"type":"response.created","response":{"model":"gpt-5.4","status":"in_progress","usage":null}}"#,
            r#"{"type":"response.in_progress","response":{"model":"gpt-5.4","status":"in_progress","usage":null}}"#,
            r#"{"type":"response.completed","response":{"model":"gpt-5.4","status":"completed","usage":{"input_tokens":11,"input_tokens_details":{"cached_tokens":4},"output_tokens":3}}}"#,
        ]))
        .await;
        assert_eq!(evidence.completeness, UsageCompleteness::Definitive);
        assert_eq!(
            (
                evidence.usage.input,
                evidence.usage.cache_read,
                evidence.usage.output
            ),
            (7, 4, 3)
        );
        assert_eq!(evidence.usage.served_model.as_deref(), Some("gpt-5.4"));
    }

    #[tokio::test]
    async fn reserved_responses_empty_completed_cannot_reuse_prior_generic_usage() {
        let polluted = || {
            sse_fixture(&[
                r#"{"type":"response.output_text.done","usage":{"input_tokens":7,"output_tokens":3}}"#,
                r#"{"type":"response.in_progress","response":{"usage":{"input_tokens":70,"output_tokens":30}}}"#,
                r#"{"type":"response.completed","response":{"model":"gpt-5.4"}}"#,
            ])
        };

        let compatible = scan_evidence(polluted()).await;
        assert_eq!(
            compatible.completeness,
            UsageCompleteness::Definitive,
            "control: compatible scanning can combine an earlier usage snapshot with a later terminal"
        );

        let strict = scan_responses_evidence(polluted()).await;
        assert_eq!(strict.completeness, UsageCompleteness::Absent);
        assert_eq!((strict.usage.input, strict.usage.output), (0, 0));
        assert!(strict.definitive().is_none());
    }

    #[tokio::test]
    async fn reserved_anthropic_accepts_only_message_stop_and_anthropic_usage() {
        let response_terminal = || {
            sse_fixture(&[
                r#"{"type":"message_start","message":{"model":"claude-sonnet-5","usage":{"input_tokens":3}}}"#,
                r#"{"type":"message_delta","usage":{"output_tokens":1}}"#,
                r#"{"type":"response.completed","response":{"usage":{"input_tokens":90,"output_tokens":80}}}"#,
            ])
        };
        let compatible_response = scan_evidence(response_terminal()).await;
        assert_eq!(
            compatible_response.completeness,
            UsageCompleteness::Definitive,
            "control: response.completed is a terminal in compatibility mode"
        );
        let strict_response = scan_anthropic_evidence(response_terminal()).await;
        assert_eq!(strict_response.completeness, UsageCompleteness::Partial);
        assert_eq!(
            (strict_response.usage.input, strict_response.usage.output),
            (3, 1),
            "foreign Responses usage must not contaminate Anthropic counts"
        );

        let done_terminal = || {
            sse_fixture(&[
                r#"{"type":"message_start","message":{"usage":{"input_tokens":3}}}"#,
                r#"{"type":"message_delta","usage":{"output_tokens":1}}"#,
                "[DONE]",
            ])
        };
        let compatible_done = scan_evidence(done_terminal()).await;
        assert_eq!(compatible_done.completeness, UsageCompleteness::Definitive);
        let strict_done = scan_anthropic_evidence(done_terminal()).await;
        assert_eq!(strict_done.completeness, UsageCompleteness::Partial);
        assert_eq!((strict_done.usage.input, strict_done.usage.output), (3, 1));

        let message_stop = scan_anthropic_evidence(sse_fixture(&[
            r#"{"type":"message_start","message":{"usage":{"input_tokens":3}}}"#,
            r#"{"type":"message_delta","usage":{"output_tokens":1}}"#,
            r#"{"type":"message_stop"}"#,
        ]))
        .await;
        assert_eq!(message_stop.completeness, UsageCompleteness::Definitive);
        assert_eq!(
            (message_stop.usage.input, message_stop.usage.output),
            (3, 1)
        );
    }

    /// BEY-7208: every Anthropic usage parser keeps the per-TTL cache-write
    /// split beside the aggregate, so paid settlement can price one-hour
    /// writes at their own rate. Absent stays `Unreported` (never a measured
    /// zero split) and a malformed object is `Invalid`.
    #[tokio::test]
    async fn anthropic_usage_parsers_keep_the_cache_write_ttl_split() {
        use crate::pricing::CacheWriteSplit;
        let split = |body: &str| {
            (
                extract_usage_evidence_from_json(body.as_bytes())
                    .usage
                    .cache_write_split,
                extract_anthropic_message_usage_evidence_from_json(body.as_bytes())
                    .usage
                    .cache_write_split,
            )
        };
        let reported = r#"{"type":"message","model":"claude-opus-5-5","usage":{"input_tokens":2,"cache_read_input_tokens":3,"cache_creation_input_tokens":10,"cache_creation":{"ephemeral_5m_input_tokens":4,"ephemeral_1h_input_tokens":6},"output_tokens":5}}"#;
        let expected = CacheWriteSplit::Reported {
            five_minute: 4,
            one_hour: 6,
        };
        assert_eq!(split(reported), (expected, expected));
        let absent = r#"{"type":"message","model":"claude-opus-5-5","usage":{"input_tokens":2,"cache_read_input_tokens":3,"cache_creation_input_tokens":10,"output_tokens":5}}"#;
        assert_eq!(
            split(absent),
            (CacheWriteSplit::Unreported, CacheWriteSplit::Unreported)
        );
        let malformed = r#"{"type":"message","model":"claude-opus-5-5","usage":{"input_tokens":2,"cache_read_input_tokens":3,"cache_creation_input_tokens":10,"cache_creation":{"ephemeral_1h_input_tokens":"6"},"output_tokens":5}}"#;
        assert_eq!(
            split(malformed),
            (CacheWriteSplit::Invalid, CacheWriteSplit::Invalid)
        );
        // The aggregate and its completeness are unchanged by the split.
        let evidence = extract_anthropic_message_usage_evidence_from_json(reported.as_bytes());
        assert_eq!(evidence.completeness, UsageCompleteness::Definitive);
        assert_eq!(evidence.usage.cache_creation, 10);

        let streamed = scan_anthropic_evidence(sse_fixture(&[
            r#"{"type":"message_start","message":{"model":"claude-opus-5-5","usage":{"input_tokens":2,"cache_read_input_tokens":3,"cache_creation_input_tokens":10,"cache_creation":{"ephemeral_5m_input_tokens":4,"ephemeral_1h_input_tokens":6}}}}"#,
            r#"{"type":"message_delta","usage":{"output_tokens":5}}"#,
            r#"{"type":"message_stop"}"#,
        ]))
        .await;
        assert_eq!(streamed.completeness, UsageCompleteness::Definitive);
        assert_eq!(streamed.usage.cache_creation, 10);
        assert_eq!(streamed.usage.cache_write_split, expected);
        let streamed_absent = scan_anthropic_evidence(sse_fixture(&[
            r#"{"type":"message_start","message":{"usage":{"input_tokens":2,"cache_creation_input_tokens":10}}}"#,
            r#"{"type":"message_delta","usage":{"output_tokens":5}}"#,
            r#"{"type":"message_stop"}"#,
        ]))
        .await;
        assert_eq!(
            streamed_absent.usage.cache_write_split,
            CacheWriteSplit::Unreported
        );
    }

    #[tokio::test]
    async fn streaming_drop_and_error_are_never_definitive() {
        use futures_util::StreamExt;

        let dropped = Arc::new(Mutex::new(None));
        let dropped_out = dropped.clone();
        let body = wrap_streaming_body_with_usage_evidence(
            sse_fixture(&[r#"{"type":"message_start","message":{"usage":{"input_tokens":42}}}"#]),
            crate::state::now_ms_pub(),
            Arc::new(move |evidence| *dropped_out.lock().unwrap() = Some(evidence)),
        );
        let mut stream = body.into_data_stream();
        assert!(stream.next().await.is_some());
        drop(stream);
        let dropped = dropped.lock().unwrap().clone().unwrap();
        assert_eq!(dropped.completeness, UsageCompleteness::Dropped);
        assert_eq!(dropped.usage.input, 42);

        let chunks = futures_util::stream::iter(vec![
            Ok::<_, std::io::Error>(Bytes::from_static(
                b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":9}}}\n\n",
            )),
            Err(std::io::Error::other("upstream stream failed")),
        ]);
        let errored = scan_evidence(Body::from_stream(chunks)).await;
        assert_eq!(errored.completeness, UsageCompleteness::StreamError);
        assert_eq!(errored.usage.input, 9);
    }

    #[tokio::test]
    async fn sse_scanner_extracts_cache_read_and_creation_a7() {
        // A cache hit reports input_tokens=2 with the bulk under cache_read — the old
        // scanner recorded logical input as 2 (A7 blindness).
        let body = sse_fixture(&[
            r#"{"type":"message_start","message":{"model":"claude-opus-4","usage":{"input_tokens":2,"cache_read_input_tokens":5000,"cache_creation_input_tokens":100}}}"#,
            r#"{"type":"message_delta","usage":{"output_tokens":42}}"#,
        ]);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let sink = {
            let s = seen.clone();
            move |u: StreamUsage| *s.lock().unwrap() = Some(u)
        };
        // wrap_streaming_body(body, req_start_ms, on_complete) — 3 args; OnComplete is Arc, not Box.
        drain_body(wrap_streaming_body(
            body,
            /*req_start_ms*/ 0,
            std::sync::Arc::new(sink),
        ))
        .await;
        let u = seen.lock().unwrap().clone().unwrap();
        assert_eq!(
            (u.input, u.cache_read, u.cache_creation, u.output),
            (2, 5000, 100, 42)
        );
        assert_eq!(u.served_model.as_deref(), Some("claude-opus-4"));
    }

    #[tokio::test]
    async fn responses_sse_usage_and_rate_limits_are_tapped_without_changing_bytes() {
        // Corpus: codex/sse-rate-limits-legacy.json (bytes moved verbatim).
        let raw = include_str!("../tests/fixtures/provider/codex/sse-rate-limits-legacy.sse");
        let usage = Arc::new(Mutex::new(None));
        let rates = Arc::new(Mutex::new(None));
        let usage_out = usage.clone();
        let rates_out = rates.clone();
        let body = wrap_streaming_body_with_codex_rates(
            Body::from(raw),
            crate::state::now_ms_pub(),
            Arc::new(move |u: StreamUsage| *usage_out.lock().unwrap() = Some(u)),
            Arc::new(move |rate| *rates_out.lock().unwrap() = Some(rate)),
        );
        let returned = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(returned.as_ref(), raw.as_bytes());
        let u = usage.lock().unwrap().clone().unwrap();
        assert_eq!((u.input, u.cache_read, u.output), (7, 3, 4));
        assert_eq!(u.served_model.as_deref(), Some("gpt-5-codex"));
        assert!(u.ttfb_ms >= 1, "first chunk must stamp a nonzero TTFB");
        let rate = rates.lock().unwrap().clone().unwrap();
        assert_eq!(rate.primary_used_percent, Some(25.0));
        // Legacy `reset_at` still parses via the fallback.
        assert_eq!(rate.primary_reset_at, Some(123));
        assert_eq!(rate.secondary_reset_at, Some(456));
        // No duration in this legacy payload -> None (consumer uses defaults).
        assert_eq!(rate.primary_window_secs, None);
        assert_eq!(rate.secondary_window_secs, None);
    }

    #[tokio::test]
    async fn responses_sse_impossible_cached_total_is_malformed() {
        let evidence = scan_evidence(sse_fixture(&[
            r#"{"type":"response.completed","response":{"model":"gpt-5.4","usage":{"input_tokens":2,"input_tokens_details":{"cached_tokens":3},"output_tokens":1}}}"#,
        ]))
        .await;
        assert_eq!(evidence.completeness, UsageCompleteness::Malformed);
        assert!(evidence.definitive().is_none());
    }

    #[tokio::test]
    async fn codex_rate_prefers_resets_at_and_parses_window_minutes() {
        // Current ChatGPT-backend format: `resets_at` + `window_minutes`.
        // Corpus: codex/sse-rate-limits-current.json (bytes moved verbatim).
        let raw = include_str!("../tests/fixtures/provider/codex/sse-rate-limits-current.sse");
        let rates = Arc::new(Mutex::new(None));
        let rates_out = rates.clone();
        let body = wrap_streaming_body_with_codex_rates(
            Body::from(raw),
            crate::state::now_ms_pub(),
            Arc::new(move |_u: StreamUsage| {}),
            Arc::new(move |rate| *rates_out.lock().unwrap() = Some(rate)),
        );
        let _ = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let r = rates.lock().unwrap().clone().unwrap();
        // `resets_at` wins over the legacy field; window_minutes*60 -> seconds.
        assert_eq!(r.primary_reset_at, Some(2000));
        assert_eq!(r.primary_window_secs, Some(300 * 60));
        assert_eq!(r.secondary_reset_at, Some(9000));
        assert_eq!(r.secondary_window_secs, Some(10080 * 60));
    }

    #[tokio::test]
    async fn codex_rate_retains_relative_reset_without_a_clock_anchor() {
        // Corpus: codex/sse-rate-limits-relative-reset.json — ONLY the relative
        // reset_after_seconds field is present. The parser must retain the raw
        // relative seconds and make NO clock call of its own; anchoring happens
        // at the one consumer clock sample (proxy::codex_stream_rate_limit_info),
        // so the clamp origin and the record stamp can never disagree.
        let raw =
            include_str!("../tests/fixtures/provider/codex/sse-rate-limits-relative-reset.sse");
        let rates = Arc::new(Mutex::new(None));
        let rates_out = rates.clone();
        let body = wrap_streaming_body_with_codex_rates(
            Body::from(raw),
            crate::state::now_ms_pub(),
            Arc::new(move |_u: StreamUsage| {}),
            Arc::new(move |rate| *rates_out.lock().unwrap() = Some(rate)),
        );
        let _ = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let r = rates.lock().unwrap().clone().unwrap();
        assert_eq!(r.primary_used_percent, Some(25.0));
        assert_eq!(r.secondary_used_percent, Some(50.0));
        assert_eq!(
            r.primary_reset_at, None,
            "a relative-only payload must NOT be anchored inside the parser (a second clock)"
        );
        assert_eq!(r.secondary_reset_at, None);
        assert_eq!(
            r.primary_reset_after_secs,
            Some(300),
            "the raw relative seconds must be retained for the consumer's anchor"
        );
        assert_eq!(r.secondary_reset_after_secs, Some(604_800));
    }

    /// Source pin (0.3.2-A D2): the SSE rate parser makes NO clock call — the
    /// consumer's single wall sample is the only anchor. In-memory sabotage arm
    /// per AGENTS.md §5.4.
    #[test]
    fn sse_rate_parser_makes_no_clock_call() {
        fn contract(source: &str) -> bool {
            let Some(body) = source
                .split_once("fn maybe_emit_codex_rate(&mut self, v: &serde_json::Value) {")
                .and_then(|(_, tail)| tail.split_once("\n    fn "))
                .map(|(body, _)| body)
            else {
                return false;
            };
            !body.contains("now_ms_pub") && !body.contains("SystemTime::now")
        }
        let source = include_str!("quota.rs");
        assert!(
            contract(source),
            "maybe_emit_codex_rate must not read a clock of its own"
        );
        let sabotaged = source.replacen(
            "primary_used_percent: window(\"primary\", \"used_percent\")",
            "primary_used_percent: { let _ = crate::state::now_ms_pub(); window(\"primary\", \"used_percent\") }",
            1,
        );
        assert_ne!(sabotaged, source, "sabotage premise missing");
        assert!(
            !contract(&sabotaged),
            "a smuggled clock call must turn the pin red"
        );
    }

    #[test]
    fn clamp_window_reset_bounds_a_far_future_reset() {
        // Far-future reset (now+55h) with no reported window -> clamped to now+5h.
        assert_eq!(
            clamp_window_reset(1_000_000, Some(1_000_000 + 55 * 3600), None, 5 * 3600),
            Some(1_000_000 + 5 * 3600)
        );
        // A reset already within the window is left untouched.
        assert_eq!(
            clamp_window_reset(1_000_000, Some(1_000_000 + 1800), None, 5 * 3600),
            Some(1_000_000 + 1800)
        );
        // A genuinely long, backend-declared window is preserved (not shortened).
        assert_eq!(
            clamp_window_reset(
                1_000_000,
                Some(1_000_000 + 6 * 24 * 3600),
                Some(7 * 24 * 3600),
                7 * 24 * 3600
            ),
            Some(1_000_000 + 6 * 24 * 3600)
        );
        // None reset stays None.
        assert_eq!(clamp_window_reset(1_000_000, None, None, 5 * 3600), None);
    }

    #[tokio::test]
    async fn dropping_stream_midway_still_settles_usage() {
        use futures_util::StreamExt;
        // Anthropic message_start carries the input token count; the client
        // disconnects before the stream ends (no message_delta, no clean EOF).
        let raw = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":42}}}\n\n";
        let completions = Arc::new(Mutex::new(Vec::new()));
        let completions_out = completions.clone();
        let body = wrap_streaming_body(
            Body::from(Bytes::from_static(raw)),
            crate::state::now_ms_pub(),
            Arc::new(move |u: StreamUsage| {
                completions_out.lock().unwrap().push((
                    u.input,
                    u.output,
                    u.delivered_output,
                    u.clean_eof,
                    u.consumer_cancelled,
                    u.first_body_observed,
                ))
            }),
        );
        let mut stream = body.into_data_stream();
        let first = stream.next().await;
        assert!(first.is_some(), "expected one chunk before disconnect");
        drop(stream); // client goes away before end-of-stream
        assert_eq!(
            completions.lock().unwrap().as_slice(),
            &[(42, 0, 0, false, Some(true), true)],
            "on_complete must fire exactly once with the tokens seen so far"
        );
    }

    #[test]
    fn dropping_before_the_first_body_poll_does_not_invent_body_progress() {
        let completed = Arc::new(Mutex::new(None));
        let completed_out = Arc::clone(&completed);
        let wrapped = wrap_streaming_body(
            Body::from(Bytes::from_static(b"provider bytes never polled")),
            crate::state::now_ms_pub(),
            Arc::new(move |usage| *completed_out.lock().unwrap() = Some(usage)),
        );
        drop(wrapped);
        let usage = completed
            .lock()
            .unwrap()
            .clone()
            .expect("dropping the unpolled body publishes one terminal receipt");
        assert_eq!(usage.consumer_cancelled, Some(true));
        assert!(!usage.first_body_observed);
        assert_eq!(usage.ttfb_ms, 0);
    }

    #[tokio::test]
    async fn empty_sse_chunk_is_not_first_body_evidence_but_nonempty_control_is() {
        use futures_util::StreamExt;

        let cancelled = Arc::new(Mutex::new(None));
        let cancelled_out = Arc::clone(&cancelled);
        let upstream = Body::from_stream(futures_util::stream::iter([Ok::<
            _,
            std::convert::Infallible,
        >(Bytes::new())]));
        let wrapped = wrap_streaming_body(
            upstream,
            crate::state::now_ms_pub(),
            Arc::new(move |usage| *cancelled_out.lock().unwrap() = Some(usage)),
        );
        let mut downstream = wrapped.into_data_stream();
        assert_eq!(
            downstream.next().await.transpose().unwrap(),
            Some(Bytes::new())
        );
        drop(downstream);
        let empty_only = cancelled.lock().unwrap().clone().unwrap();
        assert!(!empty_only.first_body_observed);
        assert_eq!(empty_only.ttfb_ms, 0);

        let completed = Arc::new(Mutex::new(None));
        let completed_out = Arc::clone(&completed);
        let raw = Bytes::from_static(b"data: {\"usage\":{\"output_tokens\":1}}\n\n");
        let upstream = Body::from_stream(futures_util::stream::iter([
            Ok::<_, std::convert::Infallible>(Bytes::new()),
            Ok(raw.clone()),
        ]));
        let wrapped = wrap_streaming_body(
            upstream,
            crate::state::now_ms_pub(),
            Arc::new(move |usage| *completed_out.lock().unwrap() = Some(usage)),
        );
        let returned = axum::body::to_bytes(wrapped, usize::MAX).await.unwrap();
        assert_eq!(returned, raw, "empty chunks remain byte-transparent");
        let nonempty = completed.lock().unwrap().clone().unwrap();
        assert!(nonempty.first_body_observed);
        assert!(nonempty.ttfb_ms >= 1);
    }

    #[tokio::test]
    async fn buffered_zero_poll_drop_is_client_disconnect_not_delivery() {
        use futures_util::StreamExt;

        let raw = Bytes::from_static(
            br#"{"model":"claude-opus-4","usage":{"input_tokens":4,"output_tokens":9}}"#,
        );
        let mut usage = extract_usage_from_json(&raw);
        usage.ttfb_ms = 3;
        let cancelled = Arc::new(Mutex::new(None));
        let cancelled_out = Arc::clone(&cancelled);
        let body = wrap_buffered_body(
            raw.clone(),
            usage.clone(),
            Arc::new(move |usage| *cancelled_out.lock().unwrap() = Some(usage)),
        );
        drop(body);
        let cancelled = cancelled.lock().unwrap().clone().unwrap();
        assert!(cancelled.first_body_observed);
        assert_eq!(cancelled.ttfb_ms, 3);
        assert_eq!(cancelled.consumer_cancelled, Some(true));
        assert!(!cancelled.clean_eof);
        assert_eq!(
            (
                cancelled.delivered_output,
                cancelled.delivered_output_observed
            ),
            (0, false)
        );

        let completed = Arc::new(Mutex::new(None));
        let completed_out = Arc::clone(&completed);
        let body = wrap_buffered_body(
            raw.clone(),
            usage,
            Arc::new(move |usage| *completed_out.lock().unwrap() = Some(usage)),
        );
        let mut downstream = body.into_data_stream();
        assert_eq!(downstream.next().await.transpose().unwrap(), Some(raw));
        assert!(
            completed.lock().unwrap().is_none(),
            "yielding bytes is not yet downstream acknowledgement"
        );
        assert!(downstream.next().await.is_none());
        let completed = completed.lock().unwrap().clone().unwrap();
        assert_eq!(completed.consumer_cancelled, Some(false));
        assert!(completed.clean_eof);
        assert_eq!(
            (
                completed.delivered_output,
                completed.delivered_output_observed
            ),
            (9, true)
        );
    }

    #[tokio::test]
    async fn upstream_body_error_is_not_mislabeled_as_consumer_cancellation() {
        use futures_util::StreamExt;

        let upstream = Body::from_stream(futures_util::stream::iter([Err::<Bytes, _>(
            std::io::Error::other("provider stream failed"),
        )]));
        let completed = Arc::new(Mutex::new(None));
        let completed_out = Arc::clone(&completed);
        let wrapped = wrap_streaming_body(
            upstream,
            crate::state::now_ms_pub(),
            Arc::new(move |usage| *completed_out.lock().unwrap() = Some(usage)),
        );
        let mut downstream = wrapped.into_data_stream();
        assert!(
            downstream.next().await.expect("one terminal item").is_err(),
            "the provider body error must remain visible downstream"
        );
        drop(downstream);
        let usage = completed
            .lock()
            .unwrap()
            .clone()
            .expect("the upstream error publishes one terminal usage receipt");
        assert!(!usage.clean_eof);
        assert!(!usage.first_body_observed);
        assert!(
            usage.consumer_cancelled == Some(false),
            "an upstream body error cannot claim the downstream consumer left"
        );
    }

    #[tokio::test]
    async fn on_complete_fires_exactly_once_on_clean_completion() {
        let raw = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":7}}}\n\nevent: message_delta\ndata: {\"usage\":{\"output_tokens\":3}}\n\n";
        let completions = Arc::new(Mutex::new(Vec::new()));
        let completions_out = completions.clone();
        let body = wrap_streaming_body(
            Body::from(Bytes::from_static(raw)),
            crate::state::now_ms_pub(),
            Arc::new(move |u: StreamUsage| {
                completions_out.lock().unwrap().push((
                    u.input,
                    u.output,
                    u.delivered_output,
                    u.clean_eof,
                    u.consumer_cancelled,
                    u.first_body_observed,
                ))
            }),
        );
        let returned = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(returned.as_ref(), raw);
        // Clean completion followed by drop must not settle twice.
        assert_eq!(
            completions.lock().unwrap().as_slice(),
            &[(7, 3, 3, true, Some(false), true)]
        );
    }

    #[tokio::test]
    async fn message_start_served_model_is_extracted() {
        // The downgrade signature: served model differs from the request.
        let raw = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-4-8\",\"usage\":{\"input_tokens\":5}}}\n\nevent: message_delta\ndata: {\"usage\":{\"output_tokens\":2}}\n\n";
        let seen = Arc::new(Mutex::new(None));
        let seen_out = seen.clone();
        let body = wrap_streaming_body(
            Body::from(Bytes::from_static(raw)),
            crate::state::now_ms_pub(),
            Arc::new(move |u: StreamUsage| *seen_out.lock().unwrap() = Some(u)),
        );
        let returned = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(returned.as_ref(), raw);
        let u = seen.lock().unwrap().clone().unwrap();
        assert_eq!((u.input, u.output), (5, 2));
        assert_eq!(u.served_model.as_deref(), Some("claude-opus-4-8"));
        assert!(u.ttfb_ms >= 1);
    }

    #[tokio::test]
    async fn stream_without_model_reports_none() {
        let raw = b"event: message_delta\ndata: {\"usage\":{\"output_tokens\":3}}\n\n";
        let seen = Arc::new(Mutex::new(None));
        let seen_out = seen.clone();
        let body = wrap_streaming_body(
            Body::from(Bytes::from_static(raw)),
            crate::state::now_ms_pub(),
            Arc::new(move |u: StreamUsage| *seen_out.lock().unwrap() = Some(u.served_model)),
        );
        let _ = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(seen.lock().unwrap().clone(), Some(None));
    }

    #[test]
    fn non_streaming_extraction_returns_served_model() {
        let body = br#"{"model":"claude-opus-4-8","usage":{"input_tokens":11,"output_tokens":7}}"#;
        let u = extract_usage_from_json(body);
        assert_eq!((u.input, u.output), (11, 7));
        assert_eq!(u.served_model.as_deref(), Some("claude-opus-4-8"));

        let body = br#"{"usage":{"prompt_tokens":3,"completion_tokens":9}}"#;
        let u = extract_usage_from_json(body);
        assert_eq!((u.input, u.output), (3, 9));
        assert!(u.served_model.is_none());

        // Production Codex 0.146 shape: a non-streaming Responses terminal is
        // returned as a completed-event envelope, not as the bare response.
        let body = br#"{"type":"response.completed","response":{"model":"gpt-5.6-sol","usage":{"input_tokens":136250,"output_tokens":8299}}}"#;
        let u = extract_usage_from_json(body);
        assert_eq!((u.input, u.output), (136_250, 8_299));
        assert_eq!(u.served_model.as_deref(), Some("gpt-5.6-sol"));

        let u = extract_usage_from_json(b"not json");
        assert_eq!((u.input, u.output, u.served_model), (0, 0, None));
        assert!(u.clean_eof, "buffering proved a clean body terminal");
        assert!(u.first_body_observed, "non-empty bytes reached the parser");
        assert_eq!(u.consumer_cancelled, Some(false));
    }

    #[test]
    fn openai_buffered_cached_details_split_total_without_inventing_missing_detail() {
        for body in [
            br#"{"model":"gpt-5.4","usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":60},"output_tokens":7}}"#.as_slice(),
            br#"{"model":"gpt-5.4","usage":{"prompt_tokens":100,"prompt_tokens_details":{"cached_tokens":60},"completion_tokens":7}}"#.as_slice(),
        ] {
            let usage = extract_usage_from_json(body);
            assert_eq!((usage.input, usage.cache_read, usage.output), (40, 60, 7));
            assert!(usage.input_observed);
            assert!(usage.cache_read_evidence.is_observed());
            assert!(usage.output_observed);
            assert_eq!(usage.cache_creation, 0);
            assert!(!usage.cache_creation_observed);
        }

        for body in [
            br#"{"usage":{"input_tokens":100,"output_tokens":7}}"#.as_slice(),
            br#"{"usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":101},"output_tokens":7}}"#.as_slice(),
            br#"{"usage":{"input_tokens":100,"prompt_tokens_details":{"cached_tokens":60},"output_tokens":7}}"#.as_slice(),
            br#"{"usage":{"prompt_tokens":100,"input_tokens_details":{"cached_tokens":60},"completion_tokens":7}}"#.as_slice(),
        ] {
            let usage = extract_usage_from_json(body);
            assert_eq!(
                (usage.input, usage.cache_read, usage.output),
                (100, 0, 7),
                "missing or invalid cache detail retains the whole prompt"
            );
            assert!(usage.input_observed);
            assert_eq!(
                usage.cache_read_evidence,
                if body.windows(b"cached_tokens".len()).any(|window| window == b"cached_tokens") {
                    CacheReadEvidence::Invalid
                } else {
                    CacheReadEvidence::Unreported
                }
            );
            assert!(usage.output_observed);
        }
    }

    #[tokio::test]
    async fn openai_chat_and_responses_streams_split_cached_prompt_details() {
        let cases = [
            (
                b"data: {\"usage\":{\"prompt_tokens\":90,\"prompt_tokens_details\":{\"cached_tokens\":50},\"completion_tokens\":4}}\n\n".as_slice(),
                "chat-completions",
            ),
            (
                b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5.4\",\"usage\":{\"input_tokens\":90,\"input_tokens_details\":{\"cached_tokens\":50},\"output_tokens\":4}}}\n\n".as_slice(),
                "responses",
            ),
            (
                b"data: {\"usage\":{\"prompt_tokens\":90}}\n\ndata: {\"usage\":{\"prompt_tokens\":90,\"prompt_tokens_details\":{\"cached_tokens\":50},\"completion_tokens\":4}}\n\n".as_slice(),
                "detail-upgrade",
            ),
        ];

        for (raw, label) in cases {
            let completed = Arc::new(Mutex::new(None));
            let completed_out = Arc::clone(&completed);
            let wrapped = wrap_streaming_body(
                Body::from(Bytes::copy_from_slice(raw)),
                crate::state::now_ms_pub(),
                Arc::new(move |usage| *completed_out.lock().unwrap() = Some(usage)),
            );
            let returned = axum::body::to_bytes(wrapped, usize::MAX).await.unwrap();
            assert_eq!(returned.as_ref(), raw, "{label} bytes changed");
            let usage = completed.lock().unwrap().clone().unwrap();
            assert_eq!(
                (usage.input, usage.cache_read, usage.output),
                (40, 50, 4),
                "{label} cached prompt split drifted"
            );
            assert!(usage.input_observed);
            assert!(usage.cache_read_evidence.is_observed());
            assert!(usage.output_observed);
            assert!(usage.delivered_output_observed);
            assert_eq!(usage.delivered_output, 4);
        }
    }

    #[tokio::test]
    async fn translated_stream_capture_publishes_native_usage_before_provider_eof() {
        use futures_util::StreamExt;

        let raw = Bytes::from_static(
            b"data: {\"model\":\"gpt-4o-mini\",\"usage\":{\"prompt_tokens\":100,\"prompt_tokens_details\":{\"cached_tokens\":60},\"completion_tokens\":20}}\n\n",
        );
        let (captured, evidence) =
            capture_streaming_usage(Body::from(raw.clone()), crate::state::now_ms_pub());
        let mut provider_body = captured.into_data_stream();
        assert_eq!(
            provider_body
                .next()
                .await
                .expect("provider yields its usage chunk")
                .expect("provider usage chunk is readable"),
            raw
        );

        // Do not poll provider EOF. A translated client stream can be dropped
        // after this provider snapshot but before the translator asks for its
        // next source chunk, so terminal-only capture would lose real usage.
        // The translated compatibility zero is acknowledged, but it does not
        // match the provider's native output and therefore cannot prove that
        // native output was delivered.
        let mut translated = StreamUsage {
            input: 0,
            input_observed: true,
            output: 0,
            output_observed: true,
            delivered_output: 0,
            delivered_output_observed: true,
            served_model: Some("claude-client-label".into()),
            clean_eof: false,
            consumer_cancelled: Some(true),
            ..StreamUsage::default()
        };
        evidence.apply_to(&mut translated);

        assert_eq!(
            (translated.input, translated.cache_read, translated.output),
            (40, 60, 20)
        );
        assert!(translated.cache_read_evidence.is_observed());
        assert_eq!(translated.served_model.as_deref(), Some("gpt-4o-mini"));
        assert_eq!(translated.delivered_output, 0);
        assert!(!translated.delivered_output_observed);
        assert!(translated.first_body_observed);
        assert!(translated.ttfb_ms >= 1);
        assert!(
            !translated.clean_eof,
            "client terminal ownership is preserved"
        );
        assert_eq!(translated.consumer_cancelled, Some(true));

        let mut exact_acknowledgement = StreamUsage {
            delivered_output: 20,
            delivered_output_observed: true,
            clean_eof: false,
            consumer_cancelled: Some(true),
            ..StreamUsage::default()
        };
        evidence.apply_to(&mut exact_acknowledgement);
        assert_eq!(exact_acknowledgement.delivered_output, 20);
        assert!(exact_acknowledgement.delivered_output_observed);

        assert!(
            provider_body.next().await.is_none(),
            "the provider-native capture reaches its clean terminal"
        );
        let mut clean_translation = StreamUsage {
            clean_eof: true,
            consumer_cancelled: Some(false),
            ..StreamUsage::default()
        };
        evidence.apply_to(&mut clean_translation);
        assert_eq!(clean_translation.delivered_output, 20);
        assert!(
            clean_translation.delivered_output_observed,
            "two clean EOFs prove full delivery even when the translated protocol carries no usage field"
        );
    }

    /// CQ-01 (VIBE-3151, the finding in VIBE-3143): Anthropic's
    /// `message_delta.usage.output_tokens` is
    /// the cumulative total so far, not an increment. A stream that reports 3
    /// and then 5 produced 5 output tokens; adding the two reads 8 and inflates
    /// settlement and the emitted usage fact.
    #[tokio::test]
    async fn anthropic_message_delta_output_tokens_are_the_cumulative_total() {
        let evidence = scan_anthropic_evidence(sse_fixture(&[
            r#"{"type":"message_start","message":{"model":"claude-opus-4-8","usage":{"input_tokens":10,"output_tokens":1}}}"#,
            r#"{"type":"message_delta","delta":{},"usage":{"output_tokens":3}}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}"#,
            r#"{"type":"message_stop"}"#,
        ]))
        .await;
        assert!(evidence.usage.output_observed);
        assert_eq!(
            evidence.usage.output, 5,
            "OBSERVED output {}; EXPECTED 5, the last cumulative message_delta total",
            evidence.usage.output
        );
        assert_eq!(evidence.usage.input, 10);
    }
}
