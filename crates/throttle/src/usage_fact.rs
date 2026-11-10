//! The EDGE half of the edge→Platform usage-fact path (RESCOPED 1.4-E, widened
//! by the analytics program W1 — `docs/design/analytics-service.md` §3).
//!
//! This module defines the typed fact the edge emits when a request completes
//! or an upstream attempt is rejected, and the sink trait the composing crate
//! implements. It is deliberately PLATFORM-FREE: no `throttle-platform`
//! dependency, no PostgreSQL, no tenant-UUID knowledge. The edge speaks only
//! its own STRING-SHAPED identity (account / provider / team / actor /
//! session) and raw counters. Resolving those strings to platform tenancy
//! UUIDs — and declaring the attribution grain — is the sole responsibility of
//! the composition point (`apps/throttle-rc`), which is the one place a
//! `throttle-platform` dependency is sanctioned. If anything in `src/` ever
//! needs to `use throttle_platform` to make this compile, the seam has been
//! drawn in the wrong place.
//!
//! ## Why every metric is `Option<u64>`
//!
//! The "omitted" distinction is load-bearing. A token metric the provider never
//! reported is `None`, NOT a numeric zero — the platform stores that as SQL
//! NULL, and conflating "unreported" with "measured zero" would silently
//! fabricate usage. The serve path already distinguishes the two through the
//! provider `*_observed` evidence bits ([`crate::quota::StreamUsage`]); this
//! fact preserves exactly that gap so the platform can too. [`UsageFact::omitted`]
//! counts the gaps, and the acceptance test asserts a real omitted count is
//! carried end-to-end rather than flattened.
//!
//! The same rule extends to every widened field: `ttfb_ms` is `None` when the
//! edge recorded `0` (= unknown), `http_status` is `None` for a transport
//! failure that never saw response headers, `settled_cost_micros` is `None`
//! on every lane the money engine did not settle ("not settled" is not zero),
//! and `list_cost_micros` is `None` for a model the price table does not know.
//!
//! ## Cost is copied evidence
//!
//! Pricing legitimately lives on the edge (`crate::pricing`). The fact carries
//! two integer micro-dollar figures COPIED from it — the paid lane's actual
//! settlement and every lane's list-price equivalent — so the platform's usage
//! module never derives or holds money; it stores evidence.
//!
//! ## The SEC-01 evidence extension (subscription-economics wave E1)
//!
//! Additive fields that keep what calibration needs and the collapsed fields
//! cannot say (PRD §6 "Value and unit semantics", Q03/Q04): experiment
//! lineage (`experiment_id`, `segment_id`), the tariff version a list price
//! was computed under, the provider-REPORTED served model kept apart from the
//! sent-model fallback ([`ModelProvenance`]), a per-class [`TokenValueState`]
//! derived from evidence (never from the number), a [`TokenVector`] that says
//! whether the four normalized classes are disjoint or why not, and the
//! provider's native counters with their inclusion semantics.
//!
//! **Seam status — INERT on the RC wire in E1.** These fields are populated
//! in process at every record site, but the RC `IngestFactWire` does not
//! serialize them yet (the platform's `deny_unknown_fields` ingest would
//! otherwise refuse the RC producer's body before the platform half lands);
//! wave E2 widens the RC wire. `experiment_id` / `segment_id` are `None` end
//! to end until wave E5's calibration runner sets them.
//!
//! ## Settlement evidence (SEC-06, subscription-economics wave E4, D6)
//!
//! [`SettlementEvidence`] is the append-only record of one paid-budget
//! settlement, linked to the fact it settles by [`SettlementKey`]: a
//! header-stage refusal by [`UsageFact::refusal_event_id`], a terminal by its
//! request id, the classifier side-call by its pre-minted fact id. The fact
//! itself is never rewritten. It travels through the defaulted
//! [`UsageFactSink::deliver_settlement`].
//!
//! **Seam status — INERT in E4.** No production sink overrides
//! `deliver_settlement` (the classic daemon has no sink; `apps/throttle-rc`'s
//! `PlatformUsageSink` keeps the no-op), so every record is built and dropped.
//! The driver is wave E6's rc lane override posting to
//! `POST /api/v1/economics/settlements`. Startup recovery and the TTL sweep
//! settle with no attempt identity and emit nothing, by design.

use std::sync::Arc;

use crate::inference_outcome::{FailureKind, FailureStage};
use crate::quota::{CacheReadEvidence, UsageCompleteness};

/// The basis of the usage figures a DispatchReceipt/1 carries (Reality
/// Refinery v1 contracts §6; card P2.4): what the provider evidence
/// establishes about the counts, mapped from the serve path's
/// [`UsageCompleteness`] and nothing else. The mapping is the ONE place the
/// edge decides how much to claim: a definitive provider terminal is
/// `observed`; some usage seen without a complete terminal is `estimated`;
/// absent, malformed, interrupted or dropped evidence is `unknown`. The
/// receipt never claims more than the parse proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageBasis {
    /// A provider terminal with explicit counts was observed.
    Observed,
    /// Some usage was observed, but no complete terminal established it.
    Estimated,
    /// No trustworthy usage evidence reached the completion tail.
    Unknown,
}

impl UsageBasis {
    /// Definitive → observed; Partial → estimated; everything else → unknown.
    pub const fn from_completeness(completeness: UsageCompleteness) -> Self {
        match completeness {
            UsageCompleteness::Definitive => Self::Observed,
            UsageCompleteness::Partial => Self::Estimated,
            UsageCompleteness::Absent
            | UsageCompleteness::Malformed
            | UsageCompleteness::StreamError
            | UsageCompleteness::Dropped => Self::Unknown,
        }
    }

    /// The wire label (`observed` | `estimated` | `unknown`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Estimated => "estimated",
            Self::Unknown => "unknown",
        }
    }
}

/// The dispatch identity a completed GOVERNED request carries (card P2.4):
/// the grant, attempt and epoch the edge admitted it under, the
/// gateway-minted `dispatch_id` within its `gateway_generation`, and what
/// was authorized. STRING-shaped like everything else on the fact: the edge
/// copies the admitted [`crate::execution_grant::DispatchAuthorization`] and
/// resolves nothing. The composing crate builds the DispatchReceipt/1 from
/// it; `None` on every ungoverned request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchIdentity {
    /// The grant's canonical UUID (`ExecutionGrantClaims::grant_id`).
    pub grant_id: String,
    /// The host's machine team (`ExecutionGrantClaims::team_id`).
    pub team_id: String,
    /// The worker host (`ExecutionGrantClaims::host_id`).
    pub host_id: String,
    /// The Worlds attempt id (`rr-attempt/…`).
    pub attempt_id: String,
    /// The epoch the dispatch was admitted under.
    pub epoch: u64,
    /// Unique per authorization within `gateway_generation`.
    pub dispatch_id: String,
    /// The gateway generation that minted `dispatch_id`.
    pub gateway_generation: u64,
    /// The authorized operation's wire name (`codex.responses`, …).
    pub operation: String,
    /// The EFFECTIVE model the authority judged and the serve loop dispatched.
    pub requested_model: String,
    /// The grant's resource class (`codex.subscription`, …) — the receipt's
    /// supply class.
    pub resource_class: String,
    /// Epoch milliseconds when the dispatch was authorized (the request's
    /// admission instant).
    pub authorized_ms: u64,
    /// The Worlds client of an ExecutionGrant/2 carrier (CAD-529); the
    /// receipt carries it so the platform files it under the grant's client.
    /// `None` for a v1 carrier.
    pub client_id: Option<String>,
    /// The client incarnation of an ExecutionGrant/2 carrier; `None` for v1.
    pub client_incarnation: Option<String>,
}

impl DispatchIdentity {
    /// Copy the admitted authorization onto the fact.
    #[must_use]
    pub fn from_authorization(
        authorization: &crate::execution_grant::DispatchAuthorization,
        authorized_ms: u64,
    ) -> Self {
        Self {
            grant_id: authorization.grant_id.clone(),
            team_id: authorization.team_id.clone(),
            host_id: authorization.host_id.clone(),
            attempt_id: authorization.attempt_id.clone(),
            epoch: authorization.epoch,
            dispatch_id: authorization.dispatch_id.clone(),
            gateway_generation: authorization.gateway_generation,
            operation: authorization.operation.wire_name().to_owned(),
            requested_model: authorization.model.clone(),
            resource_class: authorization.resource_class.clone(),
            authorized_ms,
            client_id: authorization.client_id.clone(),
            client_incarnation: authorization.client_incarnation.clone(),
        }
    }
}

/// Where the fact's served-model label came from (Q04).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelProvenance {
    /// The provider REPORTED the served model on the response
    /// (`quota::StreamUsage::served_model`); [`UsageFact::served_model`]
    /// carries it.
    Served,
    /// The provider reported no served model: [`UsageFact::model`] is the
    /// model SENT upstream (or a locally configured label), never a claim of
    /// what served, and [`UsageFact::served_model`] is `None`.
    SentFallback,
}

impl ModelProvenance {
    /// Closed snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Served => "served",
            Self::SentFallback => "sent_fallback",
        }
    }

    /// `(served_model, provenance)` from the provider-reported model only.
    /// The sent model is never an input, so it can never be claimed served.
    #[must_use]
    pub fn from_reported(reported: Option<&str>) -> (Option<String>, Self) {
        match reported.filter(|model| !model.is_empty()) {
            Some(model) => (Some(model.to_owned()), Self::Served),
            None => (None, Self::SentFallback),
        }
    }
}

/// What the edge knows about ONE token class's value (PRD §6, Q03).
///
/// Derived from EVIDENCE — the provider's observed bit (a count is `Some` iff
/// the provider reported it) and the adapter's declared schema — never from
/// the number: an unreported class is `Unknown`, never `0`; `NotApplicable`
/// only where the adapter declares the provider schema has no such class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenValueState {
    /// Reported, and greater than zero.
    ObservedPositive,
    /// Reported as zero — a measurement, not an absence.
    ObservedZero,
    /// The provider's schema has no such class (adapter semantics: OpenAI has
    /// no cache-write counter, `proxy::provider_cache_creation_is_schema_zero`).
    NotApplicable,
    /// Not reported. The count is `None`.
    Unknown,
}

impl TokenValueState {
    /// Closed snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObservedPositive => "observed_positive",
            Self::ObservedZero => "observed_zero",
            Self::NotApplicable => "not_applicable",
            Self::Unknown => "unknown",
        }
    }

    /// The state of one class: `count` is `Some` iff the provider reported
    /// it; `schema_absent` is the adapter's declaration that the provider's
    /// schema has no such class. An unreported class the adapter does not
    /// declare absent is `Unknown` — never `ObservedZero`.
    #[must_use]
    pub const fn from_evidence(count: Option<u64>, schema_absent: bool) -> Self {
        match count {
            Some(0) => Self::ObservedZero,
            Some(_) => Self::ObservedPositive,
            None if schema_absent => Self::NotApplicable,
            None => Self::Unknown,
        }
    }

    /// Whether the provider reported this class.
    #[must_use]
    pub const fn is_observed(self) -> bool {
        matches!(self, Self::ObservedPositive | Self::ObservedZero)
    }
}

/// The per-class value states of one fact. `reasoning` is always
/// [`TokenValueState::Unknown`] in E1: no `src/` parser reads a reasoning
/// counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenClassStates {
    pub input: TokenValueState,
    pub cache_write: TokenValueState,
    pub cache_read: TokenValueState,
    pub output: TokenValueState,
    pub reasoning: TokenValueState,
}

impl TokenClassStates {
    /// Every class unknown: the state of a fact that carries no usage.
    pub const UNKNOWN: Self = Self {
        input: TokenValueState::Unknown,
        cache_write: TokenValueState::Unknown,
        cache_read: TokenValueState::Unknown,
        output: TokenValueState::Unknown,
        reasoning: TokenValueState::Unknown,
    };

    /// States from the four normalized counts (each `Some` iff reported).
    /// `cache_write_schema_absent` is the adapter's declaration that the
    /// provider schema has no cache-write counter.
    #[must_use]
    pub const fn from_counts(
        input: Option<u64>,
        cache_read: Option<u64>,
        cache_write: Option<u64>,
        output: Option<u64>,
        cache_write_schema_absent: bool,
    ) -> Self {
        Self {
            input: TokenValueState::from_evidence(input, false),
            cache_write: TokenValueState::from_evidence(cache_write, cache_write_schema_absent),
            cache_read: TokenValueState::from_evidence(cache_read, false),
            output: TokenValueState::from_evidence(output, false),
            reasoning: TokenValueState::Unknown,
        }
    }
}

/// Why a fact's normalized token classes cannot be proven non-overlapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedReason {
    /// An OpenAI-family whole-prompt input with no cached-token detail: the
    /// input count includes an unknown cached subset.
    CacheSplitUnreported,
    /// The cached-token detail was malformed, exceeded its total, or mixed
    /// Anthropic and OpenAI cache classes (`CacheReadEvidence::Invalid`).
    CacheDetailInvalid,
    /// The fact's input is an UNSPLIT whole-prompt total that includes the
    /// cached subset it also reports (the classifier's generic endpoint).
    InputIncludesCache,
    /// No adapter declares this provider's counter semantics.
    UndeclaredSchema,
    /// No token class was observed at all (e.g. a header-stage refusal).
    NoTokenEvidence,
}

impl UnsupportedReason {
    /// Closed snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CacheSplitUnreported => "cache_split_unreported",
            Self::CacheDetailInvalid => "cache_detail_invalid",
            Self::InputIncludesCache => "input_includes_cache",
            Self::UndeclaredSchema => "undeclared_schema",
            Self::NoTokenEvidence => "no_token_evidence",
        }
    }
}

/// Whether the four normalized classes count each underlying token at most
/// once (Q04). `Unsupported` facts must not feed a token-price fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenVector {
    /// `input`, `cache_read`, `cache_creation` and `output` are disjoint.
    Disjoint,
    /// They cannot be proven disjoint, and why.
    Unsupported(UnsupportedReason),
}

impl TokenVector {
    /// Closed snake_case wire label (`disjoint` | `unsupported`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disjoint => "disjoint",
            Self::Unsupported(_) => "unsupported",
        }
    }
}

/// The provider counter schema an adapter declares for one fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSchema {
    /// Anthropic Messages wire (`anthropic`, `anthropic-api`, `kimi`):
    /// `input_tokens` excludes cache; cache read and creation are their own
    /// classes.
    AnthropicMessages,
    /// OpenAI-family whole-prompt input that `quota`'s parser split into
    /// uncached input plus a cached-read subset when a valid cached-token
    /// detail existed. `cache_write_schema_absent`: the provider schema has no
    /// cache-write counter.
    OpenAiSplit { cache_write_schema_absent: bool },
    /// OpenAI-compatible whole-prompt input carried UNSPLIT on the fact.
    OpenAiUnsplit,
    /// No adapter declares the counter semantics.
    Undeclared,
}

/// The derived SEC-01 token evidence of one fact: per-class states, the
/// vector verdict, and the provider's native counters with their inclusion
/// semantics. Computed once by [`TokenEvidence::derive`] at each record site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenEvidence {
    pub states: TokenClassStates,
    pub vector: TokenVector,
    pub native_input_tokens: Option<u64>,
    pub native_cache_read_tokens: Option<u64>,
    pub native_cache_write_tokens: Option<u64>,
    pub native_output_tokens: Option<u64>,
    /// Always `None` in E1: no parser reads a reasoning counter.
    pub native_reasoning_tokens: Option<u64>,
    /// Whether the NATIVE input counter includes cached tokens (`None` =
    /// unknown).
    pub input_includes_cache: Option<bool>,
    /// Whether the native output counter includes reasoning (`None` =
    /// unknown; always `None` in E1).
    pub output_includes_reasoning: Option<bool>,
}

impl TokenEvidence {
    /// A fact that observed no usage at all: every class unknown, every
    /// native counter absent, no vector.
    pub const NONE: Self = Self {
        states: TokenClassStates::UNKNOWN,
        vector: TokenVector::Unsupported(UnsupportedReason::NoTokenEvidence),
        native_input_tokens: None,
        native_cache_read_tokens: None,
        native_cache_write_tokens: None,
        native_output_tokens: None,
        native_reasoning_tokens: None,
        input_includes_cache: None,
        output_includes_reasoning: None,
    };

    /// Derive the evidence block from the fact's four normalized counts
    /// (each `Some` iff the provider reported it), the parser's cache-read
    /// evidence, and the adapter's declared schema.
    #[must_use]
    pub fn derive(
        schema: TokenSchema,
        input: Option<u64>,
        cache_read: Option<u64>,
        cache_read_evidence: CacheReadEvidence,
        cache_write: Option<u64>,
        output: Option<u64>,
    ) -> Self {
        // The cache-read class is observed only when the parser's EVIDENCE
        // says so: a count beside an unreported or invalid detail is not a
        // reading (and never joins the input total below).
        let cache_read = cache_read.filter(|_| cache_read_evidence == CacheReadEvidence::Observed);
        let cache_write_schema_absent = matches!(
            schema,
            TokenSchema::OpenAiSplit {
                cache_write_schema_absent: true
            }
        );
        let states = TokenClassStates::from_counts(
            input,
            cache_read,
            cache_write,
            output,
            cache_write_schema_absent,
        );
        let any_observed = [input, cache_read, cache_write, output]
            .iter()
            .any(Option::is_some);
        let vector = if !any_observed {
            TokenVector::Unsupported(UnsupportedReason::NoTokenEvidence)
        } else if cache_read_evidence == CacheReadEvidence::Invalid {
            TokenVector::Unsupported(UnsupportedReason::CacheDetailInvalid)
        } else {
            match (schema, cache_read_evidence) {
                (TokenSchema::AnthropicMessages, _)
                | (TokenSchema::OpenAiSplit { .. }, CacheReadEvidence::Observed) => {
                    TokenVector::Disjoint
                }
                (TokenSchema::OpenAiSplit { .. }, _) => {
                    TokenVector::Unsupported(UnsupportedReason::CacheSplitUnreported)
                }
                (TokenSchema::OpenAiUnsplit, CacheReadEvidence::Observed) => {
                    TokenVector::Unsupported(UnsupportedReason::InputIncludesCache)
                }
                (TokenSchema::OpenAiUnsplit, _) => {
                    TokenVector::Unsupported(UnsupportedReason::CacheSplitUnreported)
                }
                (TokenSchema::Undeclared, _) => {
                    TokenVector::Unsupported(UnsupportedReason::UndeclaredSchema)
                }
            }
        };
        // Native counters: the provider's own fields, reconstructed only where
        // the parser's split is an exact identity.
        let (native_input_tokens, input_includes_cache) = match schema {
            TokenSchema::AnthropicMessages => (input, Some(false)),
            // A valid split is `uncached = total - cached`, so the native
            // whole-prompt total is exactly their sum; without a valid detail
            // the parser kept the whole prompt in `input`.
            TokenSchema::OpenAiSplit { .. } => (
                match cache_read_evidence {
                    CacheReadEvidence::Observed => match (input, cache_read) {
                        (Some(uncached), Some(cached)) => uncached.checked_add(cached),
                        _ => None,
                    },
                    CacheReadEvidence::Unreported | CacheReadEvidence::Invalid => input,
                },
                Some(true),
            ),
            TokenSchema::OpenAiUnsplit => (input, Some(true)),
            TokenSchema::Undeclared => (None, None),
        };
        let declared = !matches!(schema, TokenSchema::Undeclared);
        Self {
            states,
            vector,
            native_input_tokens,
            native_cache_read_tokens: cache_read.filter(|_| declared),
            native_cache_write_tokens: cache_write.filter(|_| declared),
            native_output_tokens: output.filter(|_| declared),
            native_reasoning_tokens: None,
            input_includes_cache,
            output_includes_reasoning: None,
        }
    }
}

/// The tariff version a fact's list price was computed under:
/// `Some(pricing::API_PRICING_VERSION)` iff a list price exists, so an
/// unpriced fact never claims a tariff.
#[must_use]
pub const fn tariff_version_for(list_cost_micros: Option<u64>) -> Option<&'static str> {
    match list_cost_micros {
        Some(_) => Some(crate::pricing::API_PRICING_VERSION),
        None => None,
    }
}

/// The emitting edge LIBRARY's version (this root `throttle` crate's
/// `CARGO_PKG_VERSION`), stamped on every in-process fact.
///
/// It is the right release key only for a binary that shares this crate's
/// version — the classic daemon. The composition that actually reaches the
/// platform, `apps/throttle-rc`, is released on its own version line
/// (`throttle-rc-v…`), so its sink OVERRIDES the wire's `edge_version` with
/// the binary's own (`usage_sink::RC_EDGE_VERSION`): `analytics.release_daily`
/// groups by the release unit the owner deploys and compares, and two RC
/// releases without a root bump must not collapse into one row.
pub const EDGE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// What one fact records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageKind {
    /// One completed request (a body reached the completion tail). A
    /// `Request` whose [`UsageFact::failure`] is set is *degraded*: the body
    /// terminated abnormally but the request itself was served.
    Request,
    /// One rejected upstream ATTEMPT: the header stage answered non-2xx or the
    /// transport failed before headers. Several refusals may precede one
    /// request; each carries its own `event_id` ([`UsageFact::refusal_event_id`]).
    Refusal,
}

impl UsageKind {
    /// Closed snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Refusal => "refusal",
        }
    }
}

/// Which lane served (or attempted) the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageLane {
    /// A pooled subscription account. Never settled by the money engine.
    Subscription,
    /// The API overflow (paid) lane. Settled by the money engine.
    Paid,
    /// A classifier side-call. Answered locally (fast-allow, not selected,
    /// misconfigured, cache hit, saturated) it has no upstream account and no
    /// cost of either kind — every token metric is `None`, never a fabricated
    /// zero. When the advisory lane DID dispatch its own upstream call on the
    /// configured `classifier_account`, the fact carries that account, the
    /// tokens the response reported, and the classifier budget's settlement
    /// as copied evidence (the same rule as the paid lane).
    Classifier,
}

/// The prefix of the synthetic per-pool account a LOCALLY answered classifier
/// side-call is recorded under (`@classifier/<pool>`). A classifier fact whose
/// account carries this prefix reached no upstream account; a classifier fact
/// whose account does not is the advisory lane's real dispatching account.
pub const CLASSIFIER_PSEUDO_ACCOUNT_PREFIX: &str = "@classifier/";

/// Whether `account` is the synthetic `@classifier/<pool>` pseudo-account of
/// a locally answered side-call (as opposed to a real dispatching account).
#[must_use]
pub fn is_classifier_pseudo_account(account: &str) -> bool {
    account.starts_with(CLASSIFIER_PSEUDO_ACCOUNT_PREFIX)
}

impl UsageLane {
    /// Closed snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subscription => "subscription",
            Self::Paid => "paid",
            Self::Classifier => "classifier",
        }
    }
}

/// The closed snake_case label of a [`FailureKind`], identical to its serde
/// spelling (`#[serde(rename_all = "snake_case")]` on the enum). Spelled out
/// here so the wire fact never has to route through a JSON encoder to name a
/// failure, and so the unit test below can pin the two spellings together.
#[must_use]
pub const fn failure_kind_label(kind: FailureKind) -> &'static str {
    match kind {
        FailureKind::Configuration => "configuration",
        FailureKind::ClientAttachment => "client_attachment",
        FailureKind::AuthHelper => "auth_helper",
        FailureKind::Authentication => "authentication",
        FailureKind::AccessDenied => "access_denied",
        FailureKind::Capacity => "capacity",
        FailureKind::Quota => "quota",
        FailureKind::Connect => "connect",
        FailureKind::Timeout => "timeout",
        FailureKind::Transport => "transport",
        FailureKind::HttpRejection => "http_rejection",
        FailureKind::SemanticFailure => "semantic_failure",
        FailureKind::Incomplete => "incomplete",
        FailureKind::Malformed => "malformed",
        FailureKind::Translation => "translation",
        FailureKind::Delivery => "delivery",
        FailureKind::ResourcePressure => "resource_pressure",
        FailureKind::DaemonUnavailable => "daemon_unavailable",
        FailureKind::HarnessExit => "harness_exit",
        FailureKind::IdentityPending => "identity_pending",
        FailureKind::AmbiguousEffects => "ambiguous_effects",
        FailureKind::ObservationGap => "observation_gap",
    }
}

/// The closed snake_case label of a [`FailureStage`] (see
/// [`failure_kind_label`]).
#[must_use]
pub const fn failure_stage_label(stage: FailureStage) -> &'static str {
    match stage {
        FailureStage::Attachment => "attachment",
        FailureStage::BeforeDispatch => "before_dispatch",
        FailureStage::UpstreamHeaders => "upstream_headers",
        FailureStage::UpstreamBody => "upstream_body",
        FailureStage::DownstreamBody => "downstream_body",
        FailureStage::Translation => "translation",
        FailureStage::Harness => "harness",
        FailureStage::Observation => "observation",
    }
}

/// The edge's STRING-SHAPED attribution for a request or attempt.
///
/// None of these are platform tenancy: they are the raw attribution strings the
/// serve path already carries on its `TapMeta`. The composing crate resolves
/// them to tenant UUIDs; the edge never does, and never invents one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsageActor {
    /// Pool account id that served the request (`TapMeta::account`), or the
    /// synthetic `@classifier/<pool>` account for a classifier side-call.
    pub account: String,
    /// Provider label as the EDGE names it (`TapMeta::provider`), e.g.
    /// `"anthropic"` / `"openai"`. NOT normalized to any platform enum here —
    /// normalization is the composing crate's job.
    pub provider: String,
    /// Broker team id string when the request was a team lease, else `None`.
    /// This is the LEASE's attribution (which team's pooled account served
    /// the request), never the caller's.
    pub team: Option<String>,
    /// Broker actor id string (human website-user id or machine id) when the
    /// request carried a broker lease actor, else `None`.
    pub actor: Option<String>,
    /// Client session id when the request carried a non-empty one, else `None`.
    pub session: Option<String>,
}

/// One usage fact, in the edge's own vocabulary: a completed request or a
/// rejected upstream attempt.
///
/// Token metrics are `Option<u64>`: `Some(n)` is a provider-OBSERVED count,
/// `None` is an OMITTED metric the provider never reported (→ platform NULL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageFact {
    /// Stable per-fact id; the ingest dedup key. A completed request uses its
    /// request id; a rejected attempt uses [`UsageFact::refusal_event_id`].
    pub event_id: String,
    /// Completed request or rejected attempt.
    pub kind: UsageKind,
    /// Subscription, paid, or classifier.
    pub lane: UsageLane,
    /// String-shaped attribution the composing crate resolves to tenancy.
    pub actor: UsageActor,
    /// Served model label (response-reported when available, else the model
    /// sent upstream), when known. This COLLAPSED label keeps its historical
    /// meaning on every wire; [`Self::served_model`] and
    /// [`Self::model_provenance`] say which of the two it is.
    pub model: Option<String>,
    /// Client-requested model before any override/fallback, when known.
    pub requested_model: Option<String>,
    /// The native pool this listener serves (`claude`, `codex`, `kimi`,
    /// `deepseek`, or a legacy provider name).
    pub pool: String,
    /// The HTTP status the edge observed from upstream, or served for a
    /// completed request. `None` for a transport failure that never saw
    /// response headers — absence is not `0`.
    pub http_status: Option<u16>,
    /// Dispatched at `speed:"fast"`, or at `service_tier: "priority"` on the
    /// Codex paid lane (BEY-7223).
    pub fast: bool,
    /// Zero-based upstream attempt ordinal within the request. A completed
    /// request carries the ordinal of the attempt that served it.
    pub attempt: u32,
    /// Provider-observed input tokens (`None` = omitted).
    pub input: Option<u64>,
    /// Provider-observed cache-READ input tokens (`None` = omitted).
    pub cache_read: Option<u64>,
    /// Provider-observed cache-CREATION input tokens (`None` = omitted).
    pub cache_creation: Option<u64>,
    /// Provider-observed output tokens (`None` = omitted).
    pub output: Option<u64>,
    /// Output tokens the downstream consumer actually accepted, when the
    /// delivery boundary observed them (`None` = unknown; `Some(0)` = an
    /// observed zero).
    pub delivered_output_tokens: Option<u64>,
    /// Measured end-to-end latency, milliseconds.
    pub latency_ms: u64,
    /// Time to first upstream body byte. The edge records `0` for "unknown";
    /// that is carried as `None`, never as a zero-millisecond measurement.
    pub ttfb_ms: Option<u64>,
    /// The typed failure and the stage it surfaced at, when the attempt or
    /// body terminated abnormally. On a `Request` this marks it degraded; on a
    /// `Refusal` it is always present. Serialized by the composing crate with
    /// the snake_case labels ([`failure_kind_label`], [`failure_stage_label`]).
    pub failure: Option<(FailureKind, FailureStage)>,
    /// The money engine's settlement for this request, integer micro-dollars
    /// (`pricing::usd_to_micros(BudgetSettlement.cost_usd)`). Carried only
    /// where the money engine settled: the PAID lane, and a CLASSIFIER fact
    /// whose advisory call dispatched on the classifier's own paid account.
    /// Subscription facts and locally answered classifier facts carry `None`
    /// because they were never settled — "not settled" is not zero. A
    /// conservative settlement (the reserved hold booked because usage was
    /// unknown, or because the body failed) is still copied verbatim: this is
    /// copied evidence, never a derivation.
    pub settled_cost_micros: Option<u64>,
    /// The list-price equivalent of the observed tokens at the served model
    /// and speed (`pricing::strict_api_cost_micros_at`), integer
    /// micro-dollars, on every lane. `None` when the price table does not know
    /// the model or when no token metric was observed at all.
    pub list_cost_micros: Option<u64>,
    /// Broker-admitted actor kind for a team lease (`human` / `machine`) —
    /// the lease's attribution, not the caller's.
    pub actor_kind: Option<String>,
    /// Independently revocable machine id admitted by a machine team lease.
    pub machine: Option<String>,
    /// `x-claude-code-agent-id` (or the Codex equivalent), when present.
    pub agent_id: Option<String>,
    /// `x-claude-code-parent-agent-id`, when present.
    pub parent_agent_id: Option<String>,
    /// The dispatch identity when the request was a GOVERNED dispatch (an
    /// admitted `x-throttle-attempt` carrier), else `None` (card P2.4).
    pub dispatch: Option<DispatchIdentity>,
    /// What the provider evidence established about the counts — the same
    /// value the serve path settled budgets and outcomes on. The receipt's
    /// basis is [`UsageBasis::from_completeness`] of this. The usage fact
    /// wire (`POST /api/v1/usage/facts`) is widened with the SEC-01 evidence
    /// keys by the platform's `IngestFact` (subscription-economics wave E1);
    /// the RC producer's `IngestFactWire` follows in wave E2, so in E1 this
    /// and the evidence fields below stay in process.
    pub completeness: UsageCompleteness,
    /// The emitting edge library's version ([`EDGE_VERSION`]); the RC
    /// composition stamps its binary's version on the wire instead.
    pub edge_version: &'static str,
    /// Completion (or rejection) wall-clock, epoch milliseconds.
    pub occurred_ms: u64,
    /// SEC-01: the calibration experiment this request belonged to. `None`
    /// on every fact in E1; wave E5's runner sets it.
    pub experiment_id: Option<String>,
    /// SEC-01: the experiment segment. `None` in E1 (set by E5's runner).
    pub segment_id: Option<String>,
    /// SEC-01: the tariff version [`Self::list_cost_micros`] was computed
    /// under — [`tariff_version_for`]: present iff a list price is.
    pub tariff_version: Option<&'static str>,
    /// SEC-01: the provider-REPORTED served model only (`None` when the
    /// response reported none — the sent model is never copied here).
    pub served_model: Option<String>,
    /// SEC-01: whether [`Self::model`] is a provider report or the sent-model
    /// fallback.
    pub model_provenance: ModelProvenance,
    /// SEC-01: per-class value states (Q03), from evidence.
    pub token_states: TokenClassStates,
    /// SEC-01: whether the four normalized classes are disjoint (Q04).
    pub token_vector: TokenVector,
    /// SEC-01: the provider's native input counter (see
    /// [`Self::input_includes_cache`]).
    pub native_input_tokens: Option<u64>,
    /// SEC-01: the provider's native cache-read counter.
    pub native_cache_read_tokens: Option<u64>,
    /// SEC-01: the provider's native cache-write counter.
    pub native_cache_write_tokens: Option<u64>,
    /// SEC-01: the provider's native output counter.
    pub native_output_tokens: Option<u64>,
    /// SEC-01: the provider's native reasoning counter — always `None` in E1.
    pub native_reasoning_tokens: Option<u64>,
    /// SEC-01: whether the native input counter includes cached tokens
    /// (`None` = unknown).
    pub input_includes_cache: Option<bool>,
    /// SEC-01: whether the native output counter includes reasoning (`None`
    /// = unknown; always `None` in E1).
    pub output_includes_reasoning: Option<bool>,
}

impl UsageFact {
    /// How many of the four token metrics were OMITTED (the provider never
    /// reported them). A fact with `omitted() != 0` carries at least one SQL
    /// NULL into the platform; preserving that count end-to-end is the whole
    /// point of the `Option` shaping. Only the four token metrics count — the
    /// other optional fields are absence markers of their own kind.
    #[must_use]
    pub fn omitted(&self) -> u8 {
        [
            self.input,
            self.cache_read,
            self.cache_creation,
            self.output,
        ]
        .into_iter()
        .filter(Option::is_none)
        .count() as u8
    }

    /// The `event_id` of the rejected upstream attempt `attempt` (zero-based)
    /// of request `request_id`: `"{request_id}/a{attempt}"`. Distinct from the
    /// request's own completion id, so one request that was rejected twice
    /// and then served yields three facts with three keys.
    #[must_use]
    pub fn refusal_event_id(request_id: &str, attempt: u32) -> String {
        format!("{request_id}/a{attempt}")
    }

    /// The fact's token evidence block, as one value (the fields it is
    /// spread over on the fact).
    #[must_use]
    pub const fn token_evidence(&self) -> TokenEvidence {
        TokenEvidence {
            states: self.token_states,
            vector: self.token_vector,
            native_input_tokens: self.native_input_tokens,
            native_cache_read_tokens: self.native_cache_read_tokens,
            native_cache_write_tokens: self.native_cache_write_tokens,
            native_output_tokens: self.native_output_tokens,
            native_reasoning_tokens: self.native_reasoning_tokens,
            input_includes_cache: self.input_includes_cache,
            output_includes_reasoning: self.output_includes_reasoning,
        }
    }
}

/// Everything the forwarder needs to emit a [`UsageKind::Refusal`] fact for a
/// rejected upstream attempt, gathered by the serve loop BEFORE the forward so
/// the header-stage terminal can name the attempt it belongs to.
///
/// Plain strings and flags only — this is the edge's vocabulary, threaded
/// through `Forwarder::forward_once_attributed` and consumed by its
/// `HeaderOutcomeGuard`. It carries no credential and no body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptIdentity {
    /// The request this attempt belongs to.
    pub request_id: String,
    /// Zero-based upstream attempt ordinal.
    pub attempt: u32,
    /// Native pool name.
    pub pool: String,
    /// Which lane this attempt used.
    pub lane: UsageLane,
    /// String attribution of the account/lease being attempted.
    pub actor: UsageActor,
    /// The model sent upstream, when known.
    pub model: Option<String>,
    /// The client-requested model, when known.
    pub requested_model: Option<String>,
    /// Dispatched at `speed:"fast"`, or at `service_tier: "priority"` on the
    /// Codex paid lane (BEY-7223).
    pub fast: bool,
    /// Lease actor kind (`human` / `machine`), when a lease was attempted.
    pub actor_kind: Option<String>,
    /// Lease machine id, when a machine lease was attempted.
    pub machine: Option<String>,
    /// Client agent id header, when present.
    pub agent_id: Option<String>,
    /// Client parent-agent id header, when present.
    pub parent_agent_id: Option<String>,
    /// Request start, epoch milliseconds (latency origin).
    pub start_ms: u64,
}

/// How a paid settlement was booked (SEC-06, subscription-economics wave E4,
/// decision D6) — the edge's three words of the platform's five-word
/// `economics.settlement_evidence` basis vocabulary.
///
/// | word | meaning |
/// |---|---|
/// | `observed` | a provider-complete, exactly priced actual replaced the hold |
/// | `conservative` | a safe price was booked from an inexact actual ([`crate::state::PricingDecision::ConservativeWholePrompt`]) |
/// | `held` | no admissible actual existed, so the reservation's exact hold was booked |
///
/// The edge never emits the platform's `estimated` or `reconciled`: those are
/// platform-side derivations, not something the money engine settled. The
/// mapping is [`Self::of`] over [`crate::state::BudgetSettlement`]'s `held`
/// and `conservative` flags; `held` wins, because `conservative` is true for a
/// hold too and cannot tell the two apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum SettlementBasis {
    /// An exact, provider-complete actual.
    Observed,
    /// A conservatively priced actual (not the hold).
    Conservative,
    /// The reservation's exact hold, booked because no admissible actual
    /// existed.
    Held,
}

impl SettlementBasis {
    /// Every word, in wire order.
    pub const ALL: [Self; 3] = [Self::Observed, Self::Conservative, Self::Held];

    /// The basis of a settlement from its two flags: `held` → `held`, else
    /// `conservative` → `conservative`, else `observed`.
    #[must_use]
    pub const fn of(held: bool, conservative: bool) -> Self {
        if held {
            Self::Held
        } else if conservative {
            Self::Conservative
        } else {
            Self::Observed
        }
    }

    /// The wire word (`observed` | `conservative` | `held`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Conservative => "conservative",
            Self::Held => "held",
        }
    }
}

/// Which `StateStore::complete_budget_reservation` call site settled (SEC-06,
/// D6). A closed set of nine, one per call site in `src/proxy.rs`:
///
/// | word | call site | the fact it settles |
/// |---|---|---|
/// | `guard_settle` | `BudgetGuard::settle` (the classifier's terminals; a failed response translation) | the classifier fact; the request's degraded terminal |
/// | `guard_drop` | `BudgetGuard`'s `Drop` (a paid header-stage refusal, a transport failure, a cancelled attempt) | the attempt's refusal fact |
/// | `codex_transport` | `CodexDialect::serve`, the forward failed before headers | the attempt's refusal fact |
/// | `codex_status` | `CodexDialect::serve`, 401 / 429 / 5xx | the attempt's refusal fact |
/// | `codex_non2xx` | `CodexDialect::serve`, any other non-2xx | the attempt's refusal fact |
/// | `codex_sse_failure` | `record_codex_sse_failure` (an HTTP-200 Responses `response.failed`) | the request's degraded terminal |
/// | `tap_stream` | `tap_usage`, the streaming completion tail | the request's terminal |
/// | `tap_body_error` | `tap_usage`, a non-streaming body that could not be read | the request's degraded terminal |
/// | `tap_buffered` | `tap_usage`, the buffered completion | the request's terminal |
///
/// These nine words are the spellings the platform migration
/// `0058_economics_calibration` writes into its `settlement_evidence` site
/// CHECK, and the three [`SettlementBasis`] words are the edge subset of its
/// basis CHECK; the platform lane mirrors both from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum SettlementSite {
    /// `BudgetGuard::settle`.
    GuardSettle,
    /// `BudgetGuard`'s `Drop`.
    GuardDrop,
    /// Codex serve loop: the forward failed before response headers.
    CodexTransport,
    /// Codex serve loop: 401, 429 or 5xx.
    CodexStatus,
    /// Codex serve loop: any other non-2xx terminal.
    CodexNon2xx,
    /// `record_codex_sse_failure`.
    CodexSseFailure,
    /// `tap_usage`: the streaming completion tail.
    TapStream,
    /// `tap_usage`: an unreadable non-streaming body.
    TapBodyError,
    /// `tap_usage`: the buffered (non-streaming) completion.
    TapBuffered,
}

impl SettlementSite {
    /// Every word, in wire order.
    pub const ALL: [Self; 9] = [
        Self::GuardSettle,
        Self::GuardDrop,
        Self::CodexTransport,
        Self::CodexStatus,
        Self::CodexNon2xx,
        Self::CodexSseFailure,
        Self::TapStream,
        Self::TapBodyError,
        Self::TapBuffered,
    ];

    /// The wire word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GuardSettle => "guard_settle",
            Self::GuardDrop => "guard_drop",
            Self::CodexTransport => "codex_transport",
            Self::CodexStatus => "codex_status",
            Self::CodexNon2xx => "codex_non2xx",
            Self::CodexSseFailure => "codex_sse_failure",
            Self::TapStream => "tap_stream",
            Self::TapBodyError => "tap_body_error",
            Self::TapBuffered => "tap_buffered",
        }
    }
}

/// The identity a settlement is linked by: the fact it settles (SEC-06, D6 —
/// "settlement evidence is keyed per fact kind").
///
/// - A header-stage refusal's fact is keyed
///   [`UsageFact::refusal_event_id`]`(request_id, attempt)` — the key the
///   forwarder's `HeaderOutcomeGuard` gives the refusal fact, so two attempts
///   of one request never share a key ([`Self::refusal`]).
/// - A terminal fact (the request's completion or its degraded terminal) is
///   keyed by `request_id` itself ([`Self::terminal`]).
/// - The classifier side-call has no request id: its key is the fact id
///   pre-minted before the reservation settles, which the classifier fact
///   then reuses ([`Self::classifier`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementKey {
    /// The request the settlement belongs to; `None` for the classifier.
    pub request_id: Option<String>,
    /// Zero-based upstream attempt ordinal (`0` for the classifier).
    pub attempt: u32,
    /// The `event_id` of the fact this settlement settles.
    pub fact_event_id: String,
}

impl SettlementKey {
    /// The key of attempt `attempt`'s header-stage refusal fact.
    #[must_use]
    pub fn refusal(request_id: &str, attempt: usize) -> Self {
        let attempt = u32::try_from(attempt).unwrap_or(u32::MAX);
        Self {
            request_id: Some(request_id.to_owned()),
            attempt,
            fact_event_id: UsageFact::refusal_event_id(request_id, attempt),
        }
    }

    /// The key of the request's terminal fact (its completion or its degraded
    /// terminal), served on attempt `attempt`.
    #[must_use]
    pub fn terminal(request_id: &str, attempt: usize) -> Self {
        Self {
            request_id: Some(request_id.to_owned()),
            attempt: u32::try_from(attempt).unwrap_or(u32::MAX),
            fact_event_id: request_id.to_owned(),
        }
    }

    /// The key of a classifier side-call, whose fact id was pre-minted.
    #[must_use]
    pub fn classifier(fact_event_id: String) -> Self {
        Self {
            request_id: None,
            attempt: 0,
            fact_event_id,
        }
    }
}

/// `SettlementEvidence` v1 (SEC-06, subscription-economics wave E4, decision
/// D6): one append-only record per paid-budget settlement the edge's money
/// engine made at a `StateStore::complete_budget_reservation` call site,
/// linked to the fact it settles. The original fact is never rewritten, and
/// `UsageFact::settled_cost_micros` semantics are unchanged: a paid header
/// refusal's fact still carries `None`, and this record is where its booked
/// hold is evidenced (DEF-1609, the residue DEF-724 declared). It never
/// authorizes spend.
///
/// Platform-free like the fact: string identity and integer micro-dollars.
///
/// ## Wire body (the platform ingest's contract)
///
/// Serialized with `serde`, this is the JSON body of one item of
/// `POST /api/v1/economics/settlements`. The platform lane mirrors exactly
/// these keys:
///
/// | key | JSON type | rule |
/// |---|---|---|
/// | `reservation_id` | string | the `StateStore` reservation uuid — the dedup key; exactly one record per reservation |
/// | `request_id` | string, or absent | absent for the classifier side-call |
/// | `attempt` | integer | zero-based upstream attempt ordinal |
/// | `fact_event_id` | string | the settled fact's `event_id` ([`SettlementKey`]) |
/// | `account` | string | the budget key the reservation debited (the overflow account, or `@classifier/<account>`) |
/// | `budget_day` | string | the reservation's own budget day, never re-read at settlement |
/// | `amount_micros` | integer, or absent | `pricing::usd_to_micros` of the booked amount; ABSENT when unconvertible, never `0` |
/// | `soft_budget_overshoot_micros` | integer, or absent | increment of booked charge above the remaining daily budget; sum amounts; held charges retain held basis; additive and default-safe |
/// | `currency` | string | `"USD"` |
/// | `basis` | string | `observed`, `conservative` or `held` ([`SettlementBasis`]) |
/// | `token_vector` | array of 4 | `[input, cache_read, cache_creation, output]`, each an integer or `null`; `null` for a class the provider did not report (unreported, invalid, or absent from its schema), never `0`; all four `null` when the settlement booked the hold |
/// | `pricing_version` | string | `pricing::API_PRICING_VERSION` |
/// | `site` | string | one of the nine [`SettlementSite`] words |
/// | `settled_ms` | integer | settlement wall clock, epoch milliseconds |
/// | `edge_version` | string | [`EDGE_VERSION`] |
///
/// ## Seam status
///
/// The classic daemon has no sink, so it reaches the defaulted no-op
/// [`UsageFactSink::deliver_settlement`] and drops the record.
/// `apps/throttle-rc`'s `PlatformUsageSink` overrides it (wave E6: a durable
/// outbox kind and a bounded item kind) and posts to
/// `POST /api/v1/economics/settlements` from the install-login producer's
/// two arms (inert until a host enables the producer) and — since lanes2
/// Round 1 E4, unreleased — from an `[execution]` host whose operator opened
/// the cohort gate `[execution] deliver_settlements` (default off). DEF-1609
/// closes on E8's composed reconciliation over this wire. Startup recovery and the TTL sweep
/// (`state::complete_matching_budget_reservations`) carry no attempt identity
/// and emit no record, by design (D6 amendment).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub struct SettlementEvidence {
    /// The `StateStore` reservation uuid — the dedup key.
    pub reservation_id: String,
    /// The request this settlement belongs to; `None` for the classifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Zero-based upstream attempt ordinal.
    pub attempt: u32,
    /// The settled fact's `event_id`.
    pub fact_event_id: String,
    /// The budget key the reservation debited.
    pub account: String,
    /// The reservation's own budget day.
    pub budget_day: String,
    /// The booked amount in integer micro-dollars; `None` (serialized absent)
    /// when `pricing::usd_to_micros` refused it — never `0`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_micros: Option<u64>,
    /// Increment of booked charge above the soft daily budget's remaining amount.
    /// Sum amounts, not events; the basis distinguishes held from actual charges.
    /// Absent unless the settlement exceeds that amount; never a zero marker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_budget_overshoot_micros: Option<u64>,
    /// Always `"USD"`: the edge prices in US dollars only.
    pub currency: &'static str,
    /// How the settlement was booked.
    pub basis: SettlementBasis,
    /// The priced classes `[input, cache_read, cache_creation, output]`;
    /// `None` for a class the provider did not report — never its
    /// placeholder `0` — and every entry `None` when the settlement booked
    /// the hold.
    pub token_vector: [Option<u64>; 4],
    /// The compiled price table the edge settled under.
    pub pricing_version: &'static str,
    /// Which call site settled.
    pub site: SettlementSite,
    /// Settlement wall clock, epoch milliseconds.
    pub settled_ms: u64,
    /// The emitting edge library's version.
    pub edge_version: &'static str,
}

impl SettlementEvidence {
    /// The one currency the edge settles in.
    pub const CURRENCY: &'static str = "USD";

    /// Build the record for one settlement the money engine returned. The
    /// amount is the settlement's own `cost_usd` (the exact actual, the
    /// conservative price, or the hold), converted by the one canonical
    /// `pricing::usd_to_micros`; the token vector is the settlement's priced
    /// classes the provider reported (`BudgetSettlement::observed`), each
    /// other class absent, or all absent for a hold.
    #[must_use]
    pub fn from_settlement(
        reservation_id: &str,
        key: SettlementKey,
        settlement: &crate::state::BudgetSettlement,
        site: SettlementSite,
        settled_ms: u64,
    ) -> Self {
        // A class the provider did not REPORT (`settlement.observed`) is
        // absent, never its placeholder `0` (E4 review: an unreported cache
        // detail or OpenAI's schema-absent cache creation was posted as a
        // measured zero). A hold carries no priced vector at all.
        let counts = [
            settlement.input_tokens,
            settlement.cache_read_tokens,
            settlement.cache_creation_tokens,
            settlement.output_tokens,
        ];
        let token_vector = if settlement.held {
            [None; 4]
        } else {
            std::array::from_fn(|class| settlement.observed[class].then_some(counts[class]))
        };
        Self {
            reservation_id: reservation_id.to_owned(),
            request_id: key.request_id,
            attempt: key.attempt,
            fact_event_id: key.fact_event_id,
            account: settlement.account.clone(),
            budget_day: settlement.day.clone(),
            amount_micros: crate::pricing::usd_to_micros(settlement.cost_usd)
                .ok()
                .map(|micros| micros.0),
            soft_budget_overshoot_micros: settlement.soft_budget_overshoot_micros,
            currency: Self::CURRENCY,
            basis: SettlementBasis::of(settlement.held, settlement.conservative),
            token_vector,
            pricing_version: crate::pricing::API_PRICING_VERSION,
            site,
            settled_ms,
            edge_version: EDGE_VERSION,
        }
    }
}

/// The sink the edge delivers facts to.
///
/// The edge selects a sink through [`crate::edge_runtime::UsageSinkPolicy`]; the
/// CONCRETE platform-delivering implementation is supplied by the composing
/// crate (`apps/throttle-rc`). `deliver` runs on the request completion tail
/// and inside the forwarder's header-terminal `Drop`, so it must not block the
/// serve path — an implementation that talks to the network offloads that
/// work to a bounded queue and drops (counted) rather than waits.
pub trait UsageFactSink: Send + Sync {
    /// Accept one fact. Called exactly once per completed request and exactly
    /// once per rejected upstream attempt, preserving every omitted metric.
    fn deliver(&self, fact: UsageFact);

    /// Accept one [`SettlementEvidence`] (SEC-06, D6). Called exactly once per
    /// paid-budget reservation a `complete_budget_reservation` call site
    /// settled, on the same non-blocking terms as [`Self::deliver`].
    ///
    /// **Defaulted no-op — INERT in E4.** No production sink overrides it:
    /// `apps/throttle-rc`'s `PlatformUsageSink` and the forwarder's test sink
    /// compile unchanged and drop the record. The RC override (wave E6's rc
    /// lane, posting to `POST /api/v1/economics/settlements`) is the driver.
    fn deliver_settlement(&self, _evidence: SettlementEvidence) {}
}

/// The boxed, shareable sink the policy and app-state carry.
pub type SharedUsageFactSink = Arc<dyn UsageFactSink>;

#[cfg(test)]
mod tests {
    use super::*;

    fn fact() -> UsageFact {
        // The default actor names no provider, so no adapter declares its
        // counter semantics.
        let evidence = TokenEvidence::derive(
            TokenSchema::Undeclared,
            Some(1),
            None,
            CacheReadEvidence::Unreported,
            None,
            Some(1),
        );
        UsageFact {
            event_id: "req-1".into(),
            kind: UsageKind::Request,
            lane: UsageLane::Subscription,
            actor: UsageActor::default(),
            model: None,
            requested_model: None,
            pool: "claude".into(),
            http_status: Some(200),
            fast: false,
            attempt: 0,
            input: Some(1),
            cache_read: None,
            cache_creation: None,
            output: Some(1),
            delivered_output_tokens: None,
            latency_ms: 1,
            ttfb_ms: None,
            failure: None,
            settled_cost_micros: None,
            list_cost_micros: None,
            actor_kind: None,
            machine: None,
            agent_id: None,
            parent_agent_id: None,
            dispatch: None,
            completeness: UsageCompleteness::Definitive,
            edge_version: EDGE_VERSION,
            occurred_ms: 1,
            experiment_id: None,
            segment_id: None,
            tariff_version: None,
            served_model: None,
            model_provenance: ModelProvenance::SentFallback,
            token_states: evidence.states,
            token_vector: evidence.vector,
            native_input_tokens: evidence.native_input_tokens,
            native_cache_read_tokens: evidence.native_cache_read_tokens,
            native_cache_write_tokens: evidence.native_cache_write_tokens,
            native_output_tokens: evidence.native_output_tokens,
            native_reasoning_tokens: evidence.native_reasoning_tokens,
            input_includes_cache: evidence.input_includes_cache,
            output_includes_reasoning: evidence.output_includes_reasoning,
        }
    }

    #[test]
    fn omitted_counts_only_the_four_token_metrics() {
        // Two token metrics omitted; every OTHER optional field is also
        // absent and must not be counted — they are absence markers of their
        // own kind, not token evidence.
        let mut fact = fact();
        assert_eq!(fact.omitted(), 2);
        fact.ttfb_ms = None;
        fact.http_status = None;
        fact.settled_cost_micros = None;
        fact.list_cost_micros = None;
        fact.delivered_output_tokens = None;
        assert_eq!(fact.omitted(), 2, "non-token absences never count");
        fact.input = None;
        fact.output = None;
        assert_eq!(fact.omitted(), 4);
        fact.cache_read = Some(0);
        assert_eq!(fact.omitted(), 3, "an observed zero is not omitted");
    }

    #[test]
    fn refusal_event_id_is_request_id_slash_a_attempt() {
        assert_eq!(UsageFact::refusal_event_id("abc", 0), "abc/a0");
        assert_eq!(UsageFact::refusal_event_id("abc", 7), "abc/a7");
        assert_ne!(
            UsageFact::refusal_event_id("abc", 0),
            "abc",
            "a refusal never collides with the request's own completion id"
        );
    }

    #[test]
    fn edge_version_is_cargo_pkg_version() {
        assert_eq!(EDGE_VERSION, env!("CARGO_PKG_VERSION"));
        assert_eq!(fact().edge_version, env!("CARGO_PKG_VERSION"));
        assert!(!EDGE_VERSION.is_empty());
    }

    #[test]
    fn classifier_pseudo_account_is_recognized_by_its_prefix_only() {
        assert!(is_classifier_pseudo_account("@classifier/claude"));
        assert!(is_classifier_pseudo_account("@classifier/codex"));
        assert!(
            !is_classifier_pseudo_account("claude/classifier-account"),
            "a real dispatching account is never mistaken for the pseudo-account"
        );
        assert!(!is_classifier_pseudo_account(""));
        assert_eq!(CLASSIFIER_PSEUDO_ACCOUNT_PREFIX, "@classifier/");
    }

    fn is_snake_case(label: &str) -> bool {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            && !label.starts_with('_')
            && !label.ends_with('_')
    }

    /// Kind, lane and failure (kind × stage) labels are the edge's closed
    /// vocabularies. The attribution GRAIN (`install-login` / `lease-team` /
    /// `caller`) is deliberately not an edge type: the platform-free edge
    /// cannot know whether the install is a shared daemon, so the composing
    /// crate declares it (`throttle_rc::usage_sink::AttributionGrain`, pinned
    /// there).
    #[test]
    fn kind_lane_grain_labels_are_snake_case_and_closed() {
        // Kind and lane: every variant named, snake_case, distinct.
        let kinds = [UsageKind::Request, UsageKind::Refusal];
        let kind_labels: Vec<&str> = kinds.iter().map(|k| k.as_str()).collect();
        assert_eq!(kind_labels, ["request", "refusal"]);
        let lanes = [
            UsageLane::Subscription,
            UsageLane::Paid,
            UsageLane::Classifier,
        ];
        let lane_labels: Vec<&str> = lanes.iter().map(|l| l.as_str()).collect();
        assert_eq!(lane_labels, ["subscription", "paid", "classifier"]);
        for label in kind_labels.iter().chain(lane_labels.iter()) {
            assert!(is_snake_case(label), "{label:?} is not snake_case");
        }

        // Failure kind/stage: the hand-spelled label equals serde's
        // rename_all = "snake_case" spelling for EVERY variant, so the two
        // vocabularies can never drift (the match is exhaustive, so adding a
        // variant without a label fails to compile).
        let kinds = [
            FailureKind::Configuration,
            FailureKind::ClientAttachment,
            FailureKind::AuthHelper,
            FailureKind::Authentication,
            FailureKind::AccessDenied,
            FailureKind::Capacity,
            FailureKind::Quota,
            FailureKind::Connect,
            FailureKind::Timeout,
            FailureKind::Transport,
            FailureKind::HttpRejection,
            FailureKind::SemanticFailure,
            FailureKind::Incomplete,
            FailureKind::Malformed,
            FailureKind::Translation,
            FailureKind::Delivery,
            FailureKind::ResourcePressure,
            FailureKind::DaemonUnavailable,
            FailureKind::HarnessExit,
            FailureKind::IdentityPending,
            FailureKind::AmbiguousEffects,
            FailureKind::ObservationGap,
        ];
        for kind in kinds {
            let serde_label = serde_json::to_value(kind).unwrap();
            let label = failure_kind_label(kind);
            assert_eq!(serde_label, serde_json::Value::String(label.to_owned()));
            assert!(is_snake_case(label), "{label:?} is not snake_case");
        }
        let stages = [
            FailureStage::Attachment,
            FailureStage::BeforeDispatch,
            FailureStage::UpstreamHeaders,
            FailureStage::UpstreamBody,
            FailureStage::DownstreamBody,
            FailureStage::Translation,
            FailureStage::Harness,
            FailureStage::Observation,
        ];
        for stage in stages {
            let serde_label = serde_json::to_value(stage).unwrap();
            let label = failure_stage_label(stage);
            assert_eq!(serde_label, serde_json::Value::String(label.to_owned()));
            assert!(is_snake_case(label), "{label:?} is not snake_case");
        }
    }

    #[test]
    fn the_basis_mapping_claims_no_more_than_the_parse_proved() {
        assert_eq!(
            UsageBasis::from_completeness(UsageCompleteness::Definitive),
            UsageBasis::Observed
        );
        assert_eq!(
            UsageBasis::from_completeness(UsageCompleteness::Partial),
            UsageBasis::Estimated
        );
        for unknown in [
            UsageCompleteness::Absent,
            UsageCompleteness::Malformed,
            UsageCompleteness::StreamError,
            UsageCompleteness::Dropped,
        ] {
            assert_eq!(
                UsageBasis::from_completeness(unknown),
                UsageBasis::Unknown,
                "{unknown:?}"
            );
        }
        assert_eq!(UsageBasis::Observed.as_str(), "observed");
        assert_eq!(UsageBasis::Estimated.as_str(), "estimated");
        assert_eq!(UsageBasis::Unknown.as_str(), "unknown");
    }

    #[test]
    fn the_dispatch_identity_copies_the_authorization_verbatim() {
        let authorization = crate::execution_grant::DispatchAuthorization {
            grant_id: "g".into(),
            team_id: "t".into(),
            host_id: "h".into(),
            attempt_id: "rr-attempt/x".into(),
            epoch: 2,
            operation: crate::execution_grant::ExecutionOperation::CodexResponses,
            model: "gpt-5-codex".into(),
            max_outstanding: 4,
            resource_class: "codex.subscription".into(),
            profile_digest: "sha256:ab".into(),
            dispatch_id: "d-1".into(),
            gateway_generation: 7,
            expires_at: 10,
            client_id: Some("northwind".into()),
            client_incarnation: Some("inc-0123456789abcdef0123456789abcdef".into()),
        };
        let identity = DispatchIdentity::from_authorization(&authorization, 1_000);
        assert_eq!(identity.grant_id, "g");
        assert_eq!(identity.team_id, "t");
        assert_eq!(identity.host_id, "h");
        assert_eq!(identity.attempt_id, "rr-attempt/x");
        assert_eq!(identity.epoch, 2);
        assert_eq!(identity.dispatch_id, "d-1");
        assert_eq!(identity.gateway_generation, 7);
        assert_eq!(identity.operation, "codex.responses");
        assert_eq!(identity.requested_model, "gpt-5-codex");
        assert_eq!(identity.resource_class, "codex.subscription");
        assert_eq!(identity.authorized_ms, 1_000);
        assert_eq!(identity.client_id.as_deref(), Some("northwind"));
        assert_eq!(
            identity.client_incarnation.as_deref(),
            Some("inc-0123456789abcdef0123456789abcdef")
        );
    }

    // ---- SEC-01 (E1): the evidence extension -----------------------------

    const OPENAI: TokenSchema = TokenSchema::OpenAiSplit {
        cache_write_schema_absent: true,
    };

    /// Q03: a class's state comes from EVIDENCE — the provider's observed bit
    /// and the adapter's declared schema — never from the number. Unreported
    /// is `Unknown` (count `None`), a reported zero is `ObservedZero`, only a
    /// declared schema absence is `NotApplicable`, reasoning is `Unknown`.
    #[test]
    fn q03_token_value_state_comes_from_evidence_never_from_the_number() {
        let anthropic = TokenEvidence::derive(
            TokenSchema::AnthropicMessages,
            None,
            Some(0),
            CacheReadEvidence::Observed,
            None,
            Some(7),
        );
        assert_eq!(anthropic.states.input, TokenValueState::Unknown);
        assert_eq!(anthropic.native_input_tokens, None, "unknown is never 0");
        assert_eq!(anthropic.states.cache_read, TokenValueState::ObservedZero);
        assert_eq!(anthropic.native_cache_read_tokens, Some(0));
        assert_eq!(anthropic.states.output, TokenValueState::ObservedPositive);
        assert_eq!(
            anthropic.states.cache_write,
            TokenValueState::Unknown,
            "Anthropic HAS a cache-write class: unreported is unknown, not N/A"
        );

        let openai = TokenEvidence::derive(
            OPENAI,
            Some(60),
            Some(40),
            CacheReadEvidence::Observed,
            None,
            Some(5),
        );
        assert_eq!(
            openai.states.cache_write,
            TokenValueState::NotApplicable,
            "the OpenAI schema declares no cache-write counter"
        );
        assert_eq!(openai.native_cache_write_tokens, None);
        let undeclared_compat = TokenEvidence::derive(
            TokenSchema::OpenAiSplit {
                cache_write_schema_absent: false,
            },
            Some(60),
            None,
            CacheReadEvidence::Unreported,
            None,
            Some(5),
        );
        assert_eq!(
            undeclared_compat.states.cache_write,
            TokenValueState::Unknown,
            "N/A requires the adapter's declaration"
        );
        assert_eq!(
            undeclared_compat.states.cache_read,
            TokenValueState::Unknown
        );

        // A count beside an unreported or invalid cache detail is not a
        // reading: the state follows the evidence, not the number.
        for evidence in [CacheReadEvidence::Unreported, CacheReadEvidence::Invalid] {
            let gated =
                TokenEvidence::derive(OPENAI, Some(100), Some(101), evidence, None, Some(5));
            assert_eq!(
                gated.states.cache_read,
                TokenValueState::Unknown,
                "{evidence:?}"
            );
            assert_eq!(gated.native_cache_read_tokens, None, "{evidence:?}");
        }

        for evidence in [anthropic, openai, undeclared_compat, TokenEvidence::NONE] {
            assert_eq!(evidence.states.reasoning, TokenValueState::Unknown);
            assert_eq!(evidence.native_reasoning_tokens, None);
            assert_eq!(evidence.output_includes_reasoning, None);
        }
        assert_eq!(TokenEvidence::NONE.states, TokenClassStates::UNKNOWN);

        // Exhaustively: observed iff the count is present; an absent count is
        // Unknown unless (and only if) the schema declares the class absent.
        for count in [None, Some(0), Some(3)] {
            for schema_absent in [false, true] {
                let state = TokenValueState::from_evidence(count, schema_absent);
                assert_eq!(
                    state.is_observed(),
                    count.is_some(),
                    "{count:?}/{schema_absent}"
                );
                if count.is_none() {
                    assert_eq!(
                        state,
                        if schema_absent {
                            TokenValueState::NotApplicable
                        } else {
                            TokenValueState::Unknown
                        }
                    );
                }
            }
        }
        let labels: Vec<&str> = [
            TokenValueState::ObservedPositive,
            TokenValueState::ObservedZero,
            TokenValueState::NotApplicable,
            TokenValueState::Unknown,
        ]
        .iter()
        .map(|state| state.as_str())
        .collect();
        assert_eq!(
            labels,
            [
                "observed_positive",
                "observed_zero",
                "not_applicable",
                "unknown"
            ]
        );
    }

    /// The sum of a disjoint vector's normalized classes, and the native
    /// total each underlying token is counted in exactly once.
    fn normalized_and_native_totals(
        evidence: &TokenEvidence,
        normalized: [Option<u64>; 4],
    ) -> (u64, u64) {
        let normalized_sum = normalized.iter().flatten().sum::<u64>();
        let cache_read_outside_input = match evidence.input_includes_cache {
            Some(false) => evidence.native_cache_read_tokens.unwrap_or(0),
            _ => 0,
        };
        let native_total = evidence.native_input_tokens.unwrap_or(0)
            + cache_read_outside_input
            + evidence.native_cache_write_tokens.unwrap_or(0)
            + evidence.native_output_tokens.unwrap_or(0);
        (normalized_sum, native_total)
    }

    /// Q04: the four normalized classes either count each token once
    /// (`Disjoint`, provably against the native counters) or say why not.
    #[test]
    fn q04_disjoint_vector_counts_each_token_once_or_declares_unsupported() {
        // OpenAI whole-prompt input without a usable cached-token detail.
        let unreported = TokenEvidence::derive(
            OPENAI,
            Some(100),
            None,
            CacheReadEvidence::Unreported,
            None,
            Some(5),
        );
        assert_eq!(
            unreported.vector,
            TokenVector::Unsupported(UnsupportedReason::CacheSplitUnreported)
        );
        assert_eq!(unreported.native_input_tokens, Some(100));
        let invalid = TokenEvidence::derive(
            OPENAI,
            Some(100),
            Some(101),
            CacheReadEvidence::Invalid,
            None,
            Some(5),
        );
        assert_eq!(
            invalid.vector,
            TokenVector::Unsupported(UnsupportedReason::CacheDetailInvalid)
        );
        assert_eq!(
            invalid.native_input_tokens,
            Some(100),
            "an invalid cached detail is never added to the input total"
        );

        // A valid OpenAI split is disjoint; its native total is exactly the
        // uncached remainder plus the cached subset.
        let split = TokenEvidence::derive(
            OPENAI,
            Some(60),
            Some(40),
            CacheReadEvidence::Observed,
            None,
            Some(5),
        );
        assert_eq!(split.vector, TokenVector::Disjoint);
        assert_eq!(split.native_input_tokens, Some(100));
        assert_eq!(split.input_includes_cache, Some(true));
        let (normalized, native) =
            normalized_and_native_totals(&split, [Some(60), Some(40), None, Some(5)]);
        assert_eq!(normalized, native, "each OpenAI token counted once");

        // Anthropic: input excludes cache; sum(native) == sum(normalized).
        let classes = [Some(12), Some(3_000), Some(250), Some(80)];
        let anthropic = TokenEvidence::derive(
            TokenSchema::AnthropicMessages,
            classes[0],
            classes[1],
            CacheReadEvidence::Observed,
            classes[2],
            classes[3],
        );
        assert_eq!(anthropic.vector, TokenVector::Disjoint);
        assert_eq!(anthropic.input_includes_cache, Some(false));
        let native_sum = [
            anthropic.native_input_tokens,
            anthropic.native_cache_read_tokens,
            anthropic.native_cache_write_tokens,
            anthropic.native_output_tokens,
        ]
        .iter()
        .flatten()
        .sum::<u64>();
        assert_eq!(native_sum, classes.iter().flatten().sum::<u64>());
        let (normalized, native) = normalized_and_native_totals(&anthropic, classes);
        assert_eq!(normalized, native);

        // Everything else says why it cannot be fitted.
        assert_eq!(
            TokenEvidence::derive(
                TokenSchema::OpenAiUnsplit,
                Some(100),
                Some(40),
                CacheReadEvidence::Observed,
                None,
                Some(5),
            )
            .vector,
            TokenVector::Unsupported(UnsupportedReason::InputIncludesCache)
        );
        assert_eq!(
            TokenEvidence::derive(
                TokenSchema::Undeclared,
                Some(1),
                None,
                CacheReadEvidence::Unreported,
                None,
                Some(1),
            )
            .vector,
            TokenVector::Unsupported(UnsupportedReason::UndeclaredSchema)
        );
        assert_eq!(
            TokenEvidence::derive(
                TokenSchema::AnthropicMessages,
                Some(1),
                None,
                CacheReadEvidence::Invalid,
                None,
                Some(1),
            )
            .vector,
            TokenVector::Unsupported(UnsupportedReason::CacheDetailInvalid),
            "a hybrid cache payload is never claimed disjoint"
        );
        assert_eq!(
            TokenEvidence::derive(
                TokenSchema::AnthropicMessages,
                None,
                None,
                CacheReadEvidence::Unreported,
                None,
                None,
            )
            .vector,
            TokenVector::Unsupported(UnsupportedReason::NoTokenEvidence)
        );
        let reasons: Vec<&str> = [
            UnsupportedReason::CacheSplitUnreported,
            UnsupportedReason::CacheDetailInvalid,
            UnsupportedReason::InputIncludesCache,
            UnsupportedReason::UndeclaredSchema,
            UnsupportedReason::NoTokenEvidence,
        ]
        .iter()
        .map(|reason| reason.as_str())
        .collect();
        for label in reasons
            .iter()
            .chain(["disjoint", "unsupported", "served", "sent_fallback"].iter())
        {
            assert!(is_snake_case(label), "{label:?} is not snake_case");
        }
        assert_eq!(TokenVector::Disjoint.as_str(), "disjoint");
        assert_eq!(unreported.vector.as_str(), "unsupported");
    }

    /// Q04: the served model is the provider's report alone.
    #[test]
    fn q04_the_served_model_is_only_ever_the_provider_report() {
        assert_eq!(
            ModelProvenance::from_reported(Some("claude-fable-5")),
            (Some("claude-fable-5".to_owned()), ModelProvenance::Served)
        );
        assert_eq!(
            ModelProvenance::from_reported(None),
            (None, ModelProvenance::SentFallback)
        );
        assert_eq!(
            ModelProvenance::from_reported(Some("")),
            (None, ModelProvenance::SentFallback),
            "an empty report is no report"
        );
        assert_eq!(ModelProvenance::Served.as_str(), "served");
        assert_eq!(ModelProvenance::SentFallback.as_str(), "sent_fallback");
    }

    /// The tariff version is present exactly when a list price was computed.
    #[test]
    fn q03_tariff_version_is_present_only_when_a_list_price_was_computed() {
        assert_eq!(
            tariff_version_for(Some(3_470)),
            Some(crate::pricing::API_PRICING_VERSION)
        );
        assert_eq!(
            tariff_version_for(Some(0)),
            Some(crate::pricing::API_PRICING_VERSION),
            "a computed zero price is still priced"
        );
        assert_eq!(tariff_version_for(None), None, "unpriced claims no tariff");
        let fact = fact();
        assert_eq!(fact.list_cost_micros, None);
        assert_eq!(fact.tariff_version, None);
        assert_eq!(fact.experiment_id, None);
        assert_eq!(fact.segment_id, None);
    }

    #[test]
    fn old_settlement_evidence_without_the_overshoot_member_round_trips() {
        // Frozen predecessor wire body. Decoding must default the additive
        // member, and encoding must preserve every predecessor value.
        const OLD: &str = r#"{
            "reservation_id": "res-old", "request_id": "req-old", "attempt": 1,
            "fact_event_id": "req-old/a1", "account": "claude/api-overflow",
            "budget_day": "2026-10-08", "amount_micros": 2500000,
            "currency": "USD", "basis": "held", "token_vector": [null,null,null,null],
            "pricing_version": "pre-cp16", "site": "guard_drop",
            "settled_ms": 1791000000000, "edge_version": "0.6.58"
        }"#;
        let decoded: SettlementEvidence = serde_json::from_str(OLD).unwrap();
        assert_eq!(decoded.soft_budget_overshoot_micros, None);
        let encoded = serde_json::to_value(decoded).unwrap();
        assert_eq!(
            encoded,
            serde_json::from_str::<serde_json::Value>(OLD).unwrap()
        );
        assert!(encoded.get("soft_budget_overshoot_micros").is_none());
    }

    fn settlement(cost_usd: f64, held: bool, conservative: bool) -> crate::state::BudgetSettlement {
        crate::state::BudgetSettlement {
            account: "claude/api-overflow".into(),
            day: "2026-10-08".into(),
            cost_usd,
            account_day_spend_usd: cost_usd,
            soft_budget_overshoot_micros: None,
            input_tokens: if held { 0 } else { 12 },
            cache_read_tokens: if held { 0 } else { 34 },
            cache_creation_tokens: if held { 0 } else { 56 },
            output_tokens: if held { 0 } else { 78 },
            conservative,
            held,
            observed: [!held; 4],
        }
    }

    /// SEC-06 (D6): the evidence's two closed vocabularies are exactly the
    /// nine site words and the three edge basis words the struct docs hand
    /// the platform's 0058 CHECKs; `serde` spells each the same as
    /// `as_str`; and an amount `pricing::usd_to_micros` refuses is ABSENT on
    /// the wire, never `0`.
    #[test]
    fn settlement_evidence_serializes_closed_basis_and_site_sets_and_an_unconvertible_amount_is_absent_never_zero(
    ) {
        const SITES: [&str; 9] = [
            "guard_settle",
            "guard_drop",
            "codex_transport",
            "codex_status",
            "codex_non2xx",
            "codex_sse_failure",
            "tap_stream",
            "tap_body_error",
            "tap_buffered",
        ];
        const BASES: [&str; 3] = ["observed", "conservative", "held"];
        let sites: Vec<&str> = SettlementSite::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(sites, SITES);
        let bases: Vec<&str> = SettlementBasis::ALL.iter().map(|b| b.as_str()).collect();
        assert_eq!(bases, BASES);
        for site in SettlementSite::ALL {
            assert_eq!(
                serde_json::to_value(site).unwrap(),
                serde_json::Value::String(site.as_str().to_owned())
            );
            assert!(is_snake_case(site.as_str()), "{site:?}");
        }
        for basis in SettlementBasis::ALL {
            assert_eq!(
                serde_json::to_value(basis).unwrap(),
                serde_json::Value::String(basis.as_str().to_owned())
            );
        }
        // The edge never claims the platform-side derivations.
        for word in ["estimated", "reconciled"] {
            assert!(!bases.contains(&word), "{word} is a platform derivation");
        }
        // The struct docs are the platform ingest's contract: every word is a
        // row of its table, so the docs cannot drift from the enum.
        let source = include_str!("usage_fact.rs");
        for word in SITES.iter().chain(BASES.iter()) {
            assert!(
                source.contains(&format!("/// | `{word}` |")),
                "the docs table lacks a row for {word:?}"
            );
        }

        // A hold: the reservation's amount, every class absent, basis held.
        let key = SettlementKey::refusal("req-1", 1);
        assert_eq!(key.fact_event_id, "req-1/a1");
        let held = SettlementEvidence::from_settlement(
            "res-1",
            key,
            &settlement(2.5, true, true),
            SettlementSite::GuardDrop,
            1_791_000_000_000,
        );
        assert_eq!(held.basis, SettlementBasis::Held);
        assert_eq!(held.amount_micros, Some(2_500_000));
        assert_eq!(held.token_vector, [None; 4]);
        let wire = serde_json::to_value(&held).unwrap();
        let mut keys: Vec<&str> = wire
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut documented = vec![
            "reservation_id",
            "request_id",
            "attempt",
            "fact_event_id",
            "account",
            "budget_day",
            "amount_micros",
            "currency",
            "basis",
            "token_vector",
            "pricing_version",
            "site",
            "settled_ms",
            "edge_version",
        ];
        documented.sort_unstable();
        assert_eq!(keys, documented, "the wire keys are the documented body");
        for key in &documented {
            assert!(
                source.contains(&format!("/// | `{key}` |")),
                "the wire table lacks a row for {key:?}"
            );
        }
        assert_eq!(wire["basis"], "held");
        assert_eq!(wire["site"], "guard_drop");
        assert_eq!(wire["currency"], "USD");
        assert_eq!(wire["fact_event_id"], "req-1/a1");
        assert_eq!(wire["attempt"], 1);
        assert_eq!(
            wire["token_vector"],
            serde_json::json!([null, null, null, null])
        );
        assert_eq!(wire["pricing_version"], crate::pricing::API_PRICING_VERSION);
        assert_eq!(wire["edge_version"], EDGE_VERSION);

        // An unconvertible amount (non-finite or negative) is absent — the key
        // is not on the wire at all — never a fabricated zero.
        for unconvertible in [f64::NAN, f64::INFINITY, -1.0] {
            let evidence = SettlementEvidence::from_settlement(
                "res-2",
                SettlementKey::terminal("req-2", 0),
                &settlement(unconvertible, false, false),
                SettlementSite::TapBuffered,
                1,
            );
            assert_eq!(evidence.amount_micros, None, "{unconvertible}");
            let wire = serde_json::to_value(&evidence).unwrap();
            assert!(
                wire.get("amount_micros").is_none(),
                "{unconvertible}: absent, never 0 or null"
            );
            assert_eq!(evidence.basis, SettlementBasis::Observed);
            assert_eq!(
                evidence.fact_event_id, "req-2",
                "a terminal is keyed by its request"
            );
        }

        // A priced zero is a real price: present as 0, with its observed
        // zero classes, and the classifier key carries no request id.
        let zero = SettlementEvidence::from_settlement(
            "res-3",
            SettlementKey::classifier("clf-fact".into()),
            &crate::state::BudgetSettlement {
                input_tokens: 0,
                cache_read_tokens: 0,
                cache_creation_tokens: 0,
                output_tokens: 0,
                ..settlement(0.0, false, false)
            },
            SettlementSite::GuardSettle,
            1,
        );
        let wire = serde_json::to_value(&zero).unwrap();
        assert_eq!(wire["amount_micros"], 0);
        assert_eq!(wire["token_vector"], serde_json::json!([0, 0, 0, 0]));
        assert!(
            wire.get("request_id").is_none(),
            "the classifier has no request"
        );
        assert_eq!(wire["fact_event_id"], "clf-fact");
        assert_eq!(wire["attempt"], 0);

        // A conservatively priced actual is not a hold.
        let conservative = SettlementEvidence::from_settlement(
            "res-4",
            SettlementKey::terminal("req-4", 2),
            &settlement(0.25, false, true),
            SettlementSite::TapStream,
            1,
        );
        assert_eq!(conservative.basis, SettlementBasis::Conservative);
        assert_eq!(
            conservative.token_vector,
            [Some(12_u64), Some(34), Some(56), Some(78)]
        );
        assert_eq!(conservative.attempt, 2);

        // E4 review: a conservative whole-prompt settlement whose cache
        // detail went unreported (and whose schema has no cache creation)
        // posts those two classes ABSENT — never the placeholder `0` the
        // money engine priced around.
        let partial = SettlementEvidence::from_settlement(
            "res-5",
            SettlementKey::terminal("req-5", 0),
            &crate::state::BudgetSettlement {
                cache_read_tokens: 0,
                cache_creation_tokens: 0,
                observed: [true, false, false, true],
                ..settlement(0.25, false, true)
            },
            SettlementSite::TapStream,
            1,
        );
        assert_eq!(partial.basis, SettlementBasis::Conservative);
        assert_eq!(partial.token_vector, [Some(12_u64), None, None, Some(78)]);
        assert_eq!(
            serde_json::to_value(&partial).unwrap()["token_vector"],
            serde_json::json!([12, null, null, 78]),
            "an unreported class is null on the wire, never 0"
        );
    }

    /// The defaulted `deliver_settlement` is a no-op: a sink that overrides
    /// only `deliver` (as `apps/throttle-rc`'s `PlatformUsageSink` and the
    /// forwarder's test sink do) compiles unchanged, records facts exactly as
    /// delivered, and records nothing for a settlement.
    #[test]
    fn a_sink_without_a_settlement_override_accepts_facts_unchanged() {
        #[derive(Default)]
        struct FactsOnly(std::sync::Mutex<Vec<UsageFact>>);
        impl UsageFactSink for FactsOnly {
            fn deliver(&self, fact: UsageFact) {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(fact);
            }
        }
        let concrete = Arc::new(FactsOnly::default());
        let sink: SharedUsageFactSink = concrete.clone();
        let delivered = fact();
        sink.deliver(delivered.clone());
        let evidence = SettlementEvidence::from_settlement(
            "res-1",
            SettlementKey::refusal("req-1", 0),
            &settlement(2.5, true, true),
            SettlementSite::GuardDrop,
            1,
        );
        sink.deliver_settlement(evidence);
        let recorded = concrete
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(recorded.len(), 1, "a settlement is not a fact");
        assert_eq!(recorded[0], delivered);
        assert_eq!(
            format!("{:?}", recorded[0]),
            format!("{delivered:?}"),
            "deliver is byte-identical"
        );
    }
}
