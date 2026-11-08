//! `QuotaObservation` v1 — the raw provider-meter evidence contract (SEC-01,
//! subscription-economics program decision D1; DM-QUOTA-OBSERVATION).
//!
//! Every provider meter reaches one choke point,
//! `StateStore::update_rate_limits_at_inner` (`src/state.rs`): the Anthropic
//! unified headers, the Codex headers, the streamed `codex.rate_limits`
//! event, the `/wham/usage` resource poll and the Kimi `/usages` poll. By the
//! time a reading is stored there, enforcement normalization has already
//! destroyed measurement information — a fractional or over-100 Codex
//! percentage is clamped (and floored by the resource poll), every declared
//! window duration is bucketed into two slots, and a slot the transport
//! omitted is carried forward from the previous record, where it reads like a
//! fresh one (DEF-1611). This module is the contract that preserves what each
//! parser saw BEFORE that normalization:
//!
//! - [`RawMeterSamples`] — the raw extras each parser attaches to the
//!   `#[serde(skip)]` `RateLimitInfo::raw` field: exact header text where the
//!   transport is text, shortest-round-trip `f64` text (labelled
//!   [`DecimalTextKind::F64RoundTrip`]) where the transport already parsed a
//!   JSON number, every declared duration, and the omitted/present shape.
//! - [`QuotaObservation`] — one capture, built at the choke point BEFORE the
//!   omitted-slot carry-forward, so an omitted slot reads
//!   [`SlotEvidence::Omitted`] instead of the retained control value. Every
//!   capture carries its raw sample (the provider-native meter identity) and
//!   the meter dialect read from it ([`ObservationProvider`]); a reading
//!   with no raw sample is never captured (see "Known limits in E1").
//! - [`QuotaObservationSink`] — the platform-free delivery seam (pattern:
//!   `crate::usage_fact::UsageFactSink`). Root `src/` never depends on the
//!   platform crate; the composing binary supplies the implementation.
//!
//! An observation is measurement evidence, never routing authority: nothing
//! here feeds `RateLimitInfo` back, and the stored record, the legacy twin and
//! the state-engine payload never carry `raw` (it is moved out as the first
//! statement of the capture function). An unknown value stays `None` — never
//! `0`, never the previous record's value or stamp.
//!
//! # Seam status: INERT in E1
//!
//! [`QuotaObservationSink`] has no implementor outside this module's
//! `#[cfg(test)]` `RecordingSink`, and no production composition calls
//! `StateStore::attach_quota_observation_sink`, so in the shipped daemon and
//! in both `apps/throttle-rc` compositions (install-login and `[execution]`)
//! the store's sink slot stays empty and the raw sample is dropped at the
//! capture point without building an observation. The real-daemon driver is
//! wave E2: `apps/throttle-rc/src/agent.rs::compose_boot` attaches a sink after
//! `StateStore::load`, and the RC producer delivers each observation to
//! `POST /api/v1/usage/observations`. Until E2 lands, no observation leaves
//! the process, and no fixture-driven test here proves that path works.
//!
//! # Physical-account reference (PRD §6)
//!
//! [`QuotaObservation::physical_account`] is the capture's physical-account
//! reference and confidence: a [`PhysicalAccountKey`]
//! (kind + value: a credential digest or a provider id, never credential
//! material) whose
//! [`KeyRank`] is the confidence, plus every alias account
//! the ONE reading was applied to. A producer that holds the physical key
//! fills it through `StateStore::update_physical_rate_limits`, which stores
//! the reading for every alias but captures it ONCE — so one `/wham/usage`
//! reading of a credential shared by N aliases is one observation, never N
//! unlinked copies of one sample. `None` means the capture point held only
//! the alias: the reading is UNRESOLVED (never guessed), and the alias
//! account key is its only identity until E3's `economics.entitlement_aliases`
//! joins it (Q17).
//!
//! # Known limits in E1 (stated, not defects)
//!
//! - `parse_anthropic` and `parse_codex` keep their `None` contract: a
//!   response that carries no ordinary-window utilization the parser can
//!   READ as a number reaches no choke point and yields no observation. That
//!   is a response carrying only family (`7d_oi`) or windowless meters, and
//!   also one whose ONLY ordinary-window utilization was sent as text the
//!   parser cannot read (`12%`, `0,4`): that text is discarded with the
//!   response (the DEF-1611 loss class, residual in E1). The `None` is what
//!   the proxy's pre-store enforcement reads consume
//!   (`overage_exhausted_reset`, `overage_rejection_cooldown_ms`,
//!   `is_exhausted_response`, `compute_429_cooldown_ms`), so a record there
//!   would change routing inputs, which observation evidence never does; an
//!   observation-only path for that response is E2's to decide. When the
//!   other window IS readable, the unreadable slot is captured as a reading
//!   ([`SentUtilization::Unreadable`]), never as an omission.
//! - Only a utilization makes an unreadable text a reading. An unreadable
//!   Anthropic reset alone (`…-5h-reset` text that is no integer, with no
//!   utilization or status for the slot) leaves the slot `Omitted`: the text
//!   rides `raw`, but the wire has no column for an unreadable reset, so no
//!   reported row could carry it. The Codex header sample keeps
//!   `window-minutes` and `reset-at` as parsed integers, so a non-integer
//!   text there is not kept at all.
//! - Physical references are filled where the producer holds the key at
//!   publication: the `/wham/usage` resource poll (the credential group's
//!   `codex_resources::physical_credential_key`, authority rank) and the Kimi
//!   `/usages` poll (a fresh provider-asserted `user.userId`, authority rank,
//!   only when that poll's identity evidence is `Observed`). Header and SSE
//!   captures (`StateStore::update_rate_limits`) receive only the alias, so
//!   they are `None` — unresolved — in E1; E3's alias join resolves them.
//! - No E1 parser holds a provider DECLARATION of a meter's quantizer, so no
//!   capture carries one: E2's producer posts `quantum_rule = 'unknown'`
//!   with `quantum` and `rounding` NULL (PRD Q30: reported decimal precision
//!   alone establishes no quantum).
//! - Raw Anthropic capture is a CLOSED allowlist of unified names
//!   (`ratelimit::ANTHROPIC_RAW_HEADERS`); a name containing `remaining` or
//!   `quota` is never admitted (the §3.1.4 trap shape stays inert).
//! - **The OpenAI-compatible token-bucket headers are never captured.**
//!   `ratelimit::parse_openai` reads the `x-ratelimit-limit-tokens`,
//!   `x-ratelimit-remaining-tokens` and `x-ratelimit-reset-tokens` headers
//!   for the paid API providers (`OpenAIApi`, `OllamaCloud`, `Groq`,
//!   `Mistral`, `Together`, `OpenRouter`, `DeepSeek`, `Fireworks`) and for
//!   `Provider::OpenAI` when a response carries no `x-codex-*` header. That meter is a per-minute token bucket, which enforcement
//!   stores in the `5h` slot; it is not a subscription quota window, it has
//!   no provider-native subscription meter identity (the parser attaches no
//!   raw sample), and the platform has no label for it
//!   (`quota_observations_provider_check` is `anthropic | codex | kimi`).
//!   PRD §6 invents no subscription allowance for a paid API source. So
//!   `StateStore::emit_quota_observation` builds NO observation for a
//!   reading without a raw sample: the loss is decided and stated here, at
//!   the capture point, instead of leaving E2 to post a per-minute ratio as
//!   a five-hour quota reading. Enforcement stores the reading unchanged.
//!   Every subscription-meter parser (Anthropic, the Codex header and SSE
//!   parsers, `/wham`, Kimi) attaches a raw sample on every record it
//!   returns; the one subscription meter excluded is Z.ai, below.
//! - **The Z.ai GLM Coding Plan quota poll is never captured.**
//!   `provider::zai_usage` publishes the five-hour and weekly windows of
//!   `/api/monitor/usage/quota/limit` with `raw: None`: the platform has no
//!   `zai` provider label or Z.ai raw-sample shape (adding one is an enum
//!   and migration change outside this wave), so the capture point builds
//!   no observation for it. Lost from the evidence stream: the provider's
//!   own `percentage` / `currentValue` / `usage` / `remaining` numbers, the
//!   `nextResetTime` milliseconds, the plan `level`, the `TIME_LIMIT`
//!   (monthly MCP-tool) entry and any limit window Throttle does not map.
//!   Enforcement stores the normalized reading unchanged.

use std::sync::Arc;

use crate::account_identity::{KeyRank, PhysicalAccountKey};

/// The contract version every [`QuotaObservation`] carries.
pub const QUOTA_OBSERVATION_SCHEMA_VERSION: u32 = 1;

/// Which transport produced the reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationSource {
    /// Response headers (Anthropic unified or Codex `x-codex-*`).
    Header,
    /// The streamed Codex `codex.rate_limits` SSE event.
    Sse,
    /// The Codex `/backend-api/wham/usage` resource poll.
    ResourcePoll,
    /// The Kimi `GET /coding/v1/usages` poll.
    KimiUsages,
}

impl ObservationSource {
    /// Closed snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Sse => "sse",
            Self::ResourcePoll => "resource_poll",
            Self::KimiUsages => "kimi_usages",
        }
    }
}

/// The meter dialect of one capture: which provider's quota grammar its raw
/// sample speaks. A closed set, mirroring the platform's
/// `usage.quota_observations.provider` vocabulary (0054
/// `quota_observations_provider_check`; twin
/// `throttle_platform::schema::ObservationProvider`, pinned by
/// `apps/throttle-rc`'s `usage_sink::tests::quota_observation_labels_resolve_through_the_platform_types`).
/// Read ONLY from the raw sample ([`RawMeterSamples::provider`]) — never
/// from the pool label or the account name. `Codex` covers the ChatGPT
/// subscription's header, SSE and `/wham` resource-poll meters; no OpenAI
/// API meter is a `Codex` observation (none is captured at all).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationProvider {
    /// The `anthropic-ratelimit-unified-*` headers.
    Anthropic,
    /// The Codex `x-codex-*` headers, `codex.rate_limits` event and
    /// `/wham/usage` poll.
    Codex,
    /// The Kimi `/usages` document.
    Kimi,
}

impl ObservationProvider {
    /// Closed snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Codex => "codex",
            Self::Kimi => "kimi",
        }
    }
}

/// The unit the normalized utilization fraction is denominated in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationUnit {
    /// A provider-reported percentage/fraction of a token- or
    /// cost-denominated allowance (every header, SSE and resource-poll meter).
    Percent,
    /// An exact request-count window (Kimi `/usages`): `used / limit` in
    /// requests. Never a token-denominated quota coefficient.
    Requests,
}

impl ObservationUnit {
    /// Closed snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Percent => "percent",
            Self::Requests => "requests",
        }
    }
}

/// What one transport SENT for one slot's utilization, read before the
/// store's DEF-604 non-finite scrub. "Sent" means sent: a utilization the
/// parser could not read is still a utilization the provider reported.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SentUtilization {
    /// The transport sent no utilization for the slot.
    Absent,
    /// The parser read a number — possibly non-finite (`nan` and `inf`
    /// parse clean through `f64::from_str`), which the store then scrubs.
    Parsed(f64),
    /// The transport sent a utilization as text the parser cannot read as a
    /// number (`12%`, `0,4`, a Kimi count with no fraction); the text rides
    /// the capture's `raw`.
    Unreadable,
}

impl SentUtilization {
    /// The slot's sent utilization from the parser's value and its
    /// [`UnreadableUtilization`] mark: a parsed value wins, then the mark.
    #[must_use]
    pub const fn of(parsed: Option<f64>, unreadable: bool) -> Self {
        match parsed {
            Some(value) => Self::Parsed(value),
            None if unreadable => Self::Unreadable,
            None => Self::Absent,
        }
    }

    /// The finite value, if any: a non-finite or unreadable utilization is a
    /// reading with no number, never a number and never `0`.
    #[must_use]
    pub fn finite(self) -> Option<f64> {
        match self {
            Self::Parsed(value) if value.is_finite() => Some(value),
            Self::Parsed(_) | Self::Unreadable | Self::Absent => None,
        }
    }
}

/// Which normalized slots a parser saw a utilization SENT for that it could
/// not read as a number (SEC-01, D1). Set by `ratelimit::parse_anthropic`,
/// `ratelimit::parse_codex` and `kimi_usage::to_rate_limit_info` (a `used`
/// count sent with no fraction) on `RateLimitInfo::unreadable_utilization`
/// (`#[serde(skip)]`) and consumed only at the capture point, which takes it
/// out beside `raw`; enforcement never reads it, so the store treats such a
/// slot exactly as before (absent and carried forward when nothing else of
/// it was read).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnreadableUtilization {
    /// The short (`5h`) slot.
    pub five_hour: bool,
    /// The long (`7d`) slot.
    pub seven_day: bool,
}

/// What one transport said about one normalized slot (`5h` or `7d`).
///
/// The fields are named for their ORIGIN, because the two origins differ by
/// dialect and the wire keeps them apart. `utilization` and
/// `normalized_reset` are the edge's normalized view; `provider_status` is
/// the provider's own word. E2's producer fills the wire's
/// `normalized_utilization` from `utilization`, and the provider-reported
/// `raw_value`, `reset_at`, `reset_after_secs` and `duration_native_secs`
/// from [`QuotaObservation::raw`] only, never from `normalized_reset`.
#[derive(Debug, Clone, PartialEq)]
pub enum SlotEvidence {
    /// The transport reported the slot (`None` = that field carries nothing,
    /// never `0`).
    Reported {
        /// The edge's NORMALIZED utilization fraction (Codex clamped to
        /// `[0, 1]`; Kimi `used / limit`; Anthropic as sent). `None` also
        /// covers a utilization the transport SENT that is not a finite
        /// number (`nan`, `inf`) or not a number at all (`12%`): a reading,
        /// malformed, whose text rides the capture's `raw` sample, so the
        /// slot stays `Reported` and never reads as an omission.
        utilization: Option<f64>,
        /// The edge's NORMALIZED reset horizon (epoch seconds) as
        /// enforcement stores it: the Anthropic header value; for every
        /// Codex transport the provider's reset clamped to
        /// `now + window`, or a synthesized `now + window` horizon for an
        /// exhausted window with no usable reset; the Kimi `resetTime`
        /// epoch. Never the provider-reported reset the wire's `reset_at`
        /// and `reset_after_secs` carry: those come from `raw`.
        normalized_reset: Option<u64>,
        /// The PROVIDER's own status word for the slot, exactly as sent and
        /// read from `raw` — only Anthropic's `…-5h-status` /
        /// `…-7d-status` headers carry one. `None` for every Codex and Kimi
        /// transport: the `allowed` / `exhausted` word enforcement stores
        /// for them is the edge's derivation from the utilization, never a
        /// provider status, so it is not here and never reaches the wire's
        /// `provider_status`.
        provider_status: Option<String>,
    },
    /// The transport sent none of the slot's utilization, reset or status.
    /// The store will carry the previous record's value forward; the
    /// observation says the provider did not report it.
    Omitted,
}

impl SlotEvidence {
    /// The slot as the TRANSPORT sent it, BEFORE the store's DEF-604
    /// non-finite scrub and BEFORE the carry-forward. `Omitted` iff no
    /// utilization was SENT (parsed or not), no reset was read and no
    /// provider status was sent. A sent non-finite or unreadable utilization
    /// makes the slot `Reported` with `utilization: None` (no finite value
    /// to carry; the text is in `raw`), so this predicate differs from the
    /// store's post-scrub `incoming_5h_absent` / `incoming_7d_absent`
    /// exactly when the transport sent only such a utilization for the slot.
    ///
    /// Taking only the provider's status, and not enforcement's derived
    /// Codex/Kimi word, moves no slot between `Reported` and `Omitted`: the
    /// derived word exists exactly when a utilization does.
    #[must_use]
    pub fn from_window(
        utilization: SentUtilization,
        normalized_reset: Option<u64>,
        provider_status: Option<&str>,
    ) -> Self {
        if matches!(utilization, SentUtilization::Absent)
            && normalized_reset.is_none()
            && provider_status.is_none()
        {
            Self::Omitted
        } else {
            Self::Reported {
                utilization: utilization.finite(),
                normalized_reset,
                provider_status: provider_status.map(str::to_owned),
            }
        }
    }

    /// Whether the transport omitted this slot.
    #[must_use]
    pub const fn is_omitted(&self) -> bool {
        matches!(self, Self::Omitted)
    }
}

/// How a decimal meter value's text was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecimalTextKind {
    /// The exact bytes the provider sent (header transports).
    ExactText,
    /// The shortest text that round-trips the `f64` the transport had
    /// already parsed (SSE event, `/wham` JSON number). Not the provider's
    /// original spelling; precision beyond `f64` is already gone.
    F64RoundTrip,
}

/// Which Codex transport a [`RawMeterSamples::Codex`] sample came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexTransport {
    /// `x-codex-{primary,secondary}-*` response headers.
    Header,
    /// The streamed `codex.rate_limits` event.
    Sse,
}

/// One raw Codex window, before slot bucketing and clamping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexRawWindow {
    /// The used percentage as text — unclamped, so `123.4` stays `123.4`.
    pub used_percent_text: String,
    /// Whether `used_percent_text` is the provider's own text.
    pub text_kind: DecimalTextKind,
    /// Declared `window-minutes` (header transport), exactly as declared.
    pub window_minutes: Option<u64>,
    /// Declared window duration in seconds (SSE transport, which reports
    /// `window_minutes * 60` or `limit_window_seconds`).
    pub window_secs: Option<u64>,
    /// The provider's absolute reset, before the `now + window` clamp.
    pub reset_at: Option<u64>,
    /// The provider's relative reset (SSE `reset_after_seconds`), unanchored.
    pub reset_after_secs: Option<u64>,
}

/// One raw `/wham/usage` window, before `resource_window`'s floor and cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhamRawWindow {
    /// `serde_json::Number::to_string()` of `used_percent` — always
    /// [`DecimalTextKind::F64RoundTrip`] for a fractional value.
    pub used_percent_text: String,
    /// Always [`DecimalTextKind::F64RoundTrip`]: the JSON number was parsed.
    pub text_kind: DecimalTextKind,
    /// `limit_window_seconds`, as sent.
    pub limit_window_seconds: Option<i64>,
    /// `reset_at` (epoch seconds), as sent.
    pub reset_at: Option<i64>,
    /// `reset_after_seconds`, as sent.
    pub reset_after_seconds: Option<i64>,
}

/// One Kimi quota position, every count kept as the provider's string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KimiRawDetail {
    pub limit: Option<String>,
    pub used: Option<String>,
    pub remaining: Option<String>,
    /// RFC 3339, as sent.
    pub reset_time: Option<String>,
}

/// One Kimi `limits[]` entry — every entry, not only the 300-minute one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KimiRawLimit {
    /// `window.duration`, as sent.
    pub duration: u64,
    /// `window.timeUnit`, as sent.
    pub time_unit: String,
    pub detail: KimiRawDetail,
}

/// The raw extras one parser saw before it normalized (D1). Carried on
/// `RateLimitInfo::raw` (`#[serde(skip)]`) from the parser to the capture
/// point and nowhere else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawMeterSamples {
    /// The allowlisted `anthropic-ratelimit-unified-*` headers present on the
    /// response, `(name, exact text)` in allowlist order.
    Anthropic { headers: Vec<(String, String)> },
    /// A Codex header or SSE sample.
    Codex {
        source: CodexTransport,
        primary: Option<CodexRawWindow>,
        secondary: Option<CodexRawWindow>,
        /// `x-codex-rate-limit-reached-type`, exact text (headers only; the
        /// SSE grammar cannot carry it).
        reached_type: Option<String>,
    },
    /// A `/wham/usage` resource-poll sample.
    Wham {
        plan_type: Option<String>,
        primary: Option<WhamRawWindow>,
        secondary: Option<WhamRawWindow>,
        /// `rate_limit.limit_reached`, as sent. `None` when the body carried
        /// no boolean there — "the provider did not say" is never folded
        /// into "the provider said not reached".
        limit_reached: Option<bool>,
    },
    /// A Kimi `/usages` sample.
    Kimi {
        /// `user.membership.level`, when non-empty.
        level: Option<String>,
        /// The weekly `usage` object.
        weekly: Option<KimiRawDetail>,
        /// Every `limits[]` entry, in payload order.
        limits: Vec<KimiRawLimit>,
        /// `parallel.limit`, as sent. Parallel evidence is read from here,
        /// never from the poller's carried-forward `parallel_limit`.
        parallel_limit_text: Option<String>,
    },
}

impl RawMeterSamples {
    /// The transport this sample came from.
    #[must_use]
    pub const fn source(&self) -> ObservationSource {
        match self {
            Self::Anthropic { .. }
            | Self::Codex {
                source: CodexTransport::Header,
                ..
            } => ObservationSource::Header,
            Self::Codex {
                source: CodexTransport::Sse,
                ..
            } => ObservationSource::Sse,
            Self::Wham { .. } => ObservationSource::ResourcePoll,
            Self::Kimi { .. } => ObservationSource::KimiUsages,
        }
    }

    /// The meter dialect this sample speaks.
    #[must_use]
    pub const fn provider(&self) -> ObservationProvider {
        match self {
            Self::Anthropic { .. } => ObservationProvider::Anthropic,
            Self::Codex { .. } | Self::Wham { .. } => ObservationProvider::Codex,
            Self::Kimi { .. } => ObservationProvider::Kimi,
        }
    }

    /// The provider's own status word for the short (`5h`) slot, exactly as
    /// sent: the `anthropic-ratelimit-unified-5h-status` header. `None` for
    /// every other dialect, whose grammar sends no per-slot status (the
    /// Codex `reached_type` is an account-level enforcement signal, kept in
    /// the sample as itself).
    #[must_use]
    pub fn provider_status_5h(&self) -> Option<&str> {
        self.anthropic_header("anthropic-ratelimit-unified-5h-status")
    }

    /// The provider's own status word for the long (`7d`) slot; see
    /// [`Self::provider_status_5h`].
    #[must_use]
    pub fn provider_status_7d(&self) -> Option<&str> {
        self.anthropic_header("anthropic-ratelimit-unified-7d-status")
    }

    /// One allowlisted Anthropic header's exact text, when this is an
    /// Anthropic sample that carries it.
    fn anthropic_header(&self, name: &str) -> Option<&str> {
        match self {
            Self::Anthropic { headers } => headers
                .iter()
                .find(|(captured, _)| captured == name)
                .map(|(_, text)| text.as_str()),
            Self::Codex { .. } | Self::Wham { .. } | Self::Kimi { .. } => None,
        }
    }
}

/// The physical provider account one capture belongs to (PRD §6
/// "physical-account reference/confidence"), where the producer holds it.
///
/// The key is the edge's existing identity key
/// ([`PhysicalAccountKey`]: the Codex `physical_credential_key` digest, the
/// Kimi provider-asserted user id, or the Anthropic email-witness digest) —
/// never credential material. Its [`KeyRank`] is the confidence: `Authority`
/// establishes the physical account, `Witness` only proposes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalAccountRef {
    /// The physical-account key (kind + redacted value).
    pub key: PhysicalAccountKey,
    /// Every alias account (store key) this ONE reading was applied to,
    /// sorted and deduplicated, never empty. The capture's
    /// [`QuotaObservation::account`] is the first.
    pub aliases: Vec<String>,
}

impl PhysicalAccountRef {
    /// A reading of one physical account applied to every alias in
    /// `aliases` (sorted, deduplicated). `None` when there is no alias: a
    /// reading applied to no account is not a capture.
    #[must_use]
    pub fn shared(
        key: PhysicalAccountKey,
        aliases: impl IntoIterator<Item = String>,
    ) -> Option<Self> {
        let mut aliases: Vec<String> = aliases.into_iter().collect();
        aliases.sort();
        aliases.dedup();
        (!aliases.is_empty()).then_some(Self { key, aliases })
    }

    /// A reading of one physical account applied to one alias.
    #[must_use]
    pub fn single(key: PhysicalAccountKey, alias: &str) -> Self {
        Self {
            key,
            aliases: vec![alias.to_owned()],
        }
    }

    /// The confidence of the reference: the key's rank.
    #[must_use]
    pub fn confidence(&self) -> KeyRank {
        self.key.rank()
    }

    /// Closed snake_case wire label of the key's kind — the platform's
    /// `usage.quota_observations.physical_key_kind` vocabulary (0054).
    #[must_use]
    pub fn kind_label(&self) -> &'static str {
        physical_key_kind_label(&self.key)
    }

    /// Closed snake_case wire label of the confidence — the platform's
    /// `usage.quota_observations.physical_key_rank` vocabulary (0054).
    #[must_use]
    pub fn confidence_label(&self) -> &'static str {
        key_rank_label(self.confidence())
    }
}

/// The wire label of one [`PhysicalAccountKey`] kind. Exhaustive, so a new
/// key kind cannot reach the wire without a label (and the platform CHECK
/// it must join).
#[must_use]
pub const fn physical_key_kind_label(key: &PhysicalAccountKey) -> &'static str {
    match key {
        PhysicalAccountKey::CodexCredential(_) => "codex_credential",
        PhysicalAccountKey::AnthropicEmailWitness(_) => "anthropic_email_witness",
        PhysicalAccountKey::KimiUserId(_) => "kimi_user_id",
    }
}

/// The wire label of one [`KeyRank`].
#[must_use]
pub const fn key_rank_label(rank: KeyRank) -> &'static str {
    match rank {
        KeyRank::Authority => "authority",
        KeyRank::Witness => "witness",
    }
}

/// One raw provider-meter reading (v1), captured at the store's choke point
/// before carry-forward.
#[derive(Debug, Clone, PartialEq)]
pub struct QuotaObservation {
    /// Always [`QUOTA_OBSERVATION_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The pool account the reading belongs to (the store key). For a
    /// reading shared by several aliases, the first of
    /// [`PhysicalAccountRef::aliases`].
    pub account: String,
    /// The physical-account reference and confidence (PRD §6), where the
    /// producer held one. `None` = unresolved: the alias is the only key,
    /// never a guessed physical account.
    pub physical_account: Option<PhysicalAccountRef>,
    /// The store namespace (pool label) the update arrived through; the
    /// unscoped legacy store reads `claude`. A label, never a provider claim:
    /// the dialect is [`Self::provider`].
    pub pool: String,
    /// The meter dialect, read from [`Self::raw`].
    pub provider: ObservationProvider,
    /// The transport, read from [`Self::raw`].
    pub source: ObservationSource,
    /// The store's one wall sample for this update. `None` when the store
    /// had no usable clock — never `0`, never the previous record's stamp.
    pub observed_ms: Option<u64>,
    /// Percent of an allowance, or exact requests.
    pub unit: ObservationUnit,
    /// The short (`5h`) slot as this transport reported it: the edge's
    /// normalized utilization and reset, the provider's own status word.
    pub five_hour: SlotEvidence,
    /// The long (`7d`) slot as this transport reported it (as
    /// [`Self::five_hour`]).
    pub seven_day: SlotEvidence,
    /// The parser's raw extras. Every capture has them: they are its
    /// provider-native meter identity (PRD §6) — the unified header names,
    /// the Codex primary/secondary windows with their declared durations,
    /// the `/wham` windows, the Kimi `limits[]` entries — from which E2's
    /// producer names each row's `meter_id`. A reading with no raw sample is
    /// not captured (module docs, "Known limits in E1").
    pub raw: RawMeterSamples,
}

impl QuotaObservation {
    /// Assemble one capture. Pure: the caller supplies the one wall sample.
    /// The dialect and the transport are read from `raw`, never guessed from
    /// the unit or the pool.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn capture(
        account: &str,
        physical_account: Option<PhysicalAccountRef>,
        pool: &str,
        observed_ms: Option<u64>,
        unit: ObservationUnit,
        five_hour: SlotEvidence,
        seven_day: SlotEvidence,
        raw: RawMeterSamples,
    ) -> Self {
        Self {
            schema_version: QUOTA_OBSERVATION_SCHEMA_VERSION,
            account: account.to_owned(),
            physical_account,
            pool: pool.to_owned(),
            provider: raw.provider(),
            source: raw.source(),
            observed_ms,
            unit,
            five_hour,
            seven_day,
            raw,
        }
    }
}

/// Where captured observations go.
///
/// Platform-free, like `crate::usage_fact::UsageFactSink`: the composing
/// crate supplies the concrete implementation. `deliver` runs inside
/// `StateStore::update_rate_limits_at_inner` — on the request completion
/// path, on the Codex SSE callback, on the `/wham` resource poll and on the
/// Kimi poller — with no store lock held, so it MUST NOT block: an
/// implementation that talks to the network enqueues into a bounded queue and
/// drops (counted) rather than waits.
///
/// INERT in E1: no production implementor, nothing attaches one. Driver: E2's
/// `apps/throttle-rc/src/agent.rs::compose_boot`.
pub trait QuotaObservationSink: Send + Sync {
    /// Accept one observation. Called exactly once per captured provider
    /// reading: once per store update whose record carries a raw sample
    /// (a raw-less reading — the OpenAI-compatible token bucket — is never
    /// captured), except that a reading stored for several aliases of one
    /// physical account (`StateStore::update_physical_rate_limits`) is
    /// delivered once, under its first alias, with every alias named in
    /// [`PhysicalAccountRef::aliases`].
    fn deliver(&self, observation: QuotaObservation);
}

/// The shareable sink the store carries.
pub type SharedQuotaObservationSink = Arc<dyn QuotaObservationSink>;

/// Test-only sink that keeps every delivered observation in order.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct RecordingSink {
    observations: std::sync::Mutex<Vec<QuotaObservation>>,
}

#[cfg(test)]
impl RecordingSink {
    /// Every observation delivered so far, in delivery order.
    pub(crate) fn observations(&self) -> Vec<QuotaObservation> {
        self.observations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
impl QuotaObservationSink for RecordingSink {
    fn deliver(&self, observation: QuotaObservation) {
        self.observations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(observation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_closed_snake_case() {
        let sources = [
            ObservationSource::Header,
            ObservationSource::Sse,
            ObservationSource::ResourcePoll,
            ObservationSource::KimiUsages,
        ];
        let labels: Vec<&str> = sources.iter().map(|source| source.as_str()).collect();
        assert_eq!(labels, ["header", "sse", "resource_poll", "kimi_usages"]);
        assert_eq!(ObservationUnit::Percent.as_str(), "percent");
        assert_eq!(ObservationUnit::Requests.as_str(), "requests");
        let providers: Vec<&str> = [
            ObservationProvider::Anthropic,
            ObservationProvider::Codex,
            ObservationProvider::Kimi,
        ]
        .iter()
        .map(|provider| provider.as_str())
        .collect();
        assert_eq!(providers, ["anthropic", "codex", "kimi"]);
    }

    #[test]
    fn a_slot_is_omitted_only_when_nothing_was_reported() {
        use super::SentUtilization::{Absent, Parsed, Unreadable};
        assert!(SlotEvidence::from_window(Absent, None, None).is_omitted());
        // A reported zero is a reading, not an omission.
        assert_eq!(
            SlotEvidence::from_window(Parsed(0.0), None, None),
            SlotEvidence::Reported {
                utilization: Some(0.0),
                normalized_reset: None,
                provider_status: None,
            }
        );
        assert!(!SlotEvidence::from_window(Absent, Some(1), None).is_omitted());
        assert!(!SlotEvidence::from_window(Absent, None, Some("allowed")).is_omitted());
        // A SENT non-finite utilization is a malformed reading, never an
        // omission, and never stored as a number.
        let malformed = SlotEvidence::Reported {
            utilization: None,
            normalized_reset: None,
            provider_status: None,
        };
        for sent in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                SlotEvidence::from_window(Parsed(sent), None, None),
                malformed,
                "{sent}"
            );
        }
        // A SENT utilization the parser could not read at all is likewise a
        // reading with no number (review fixes, round 5).
        assert_eq!(
            SlotEvidence::from_window(Unreadable, None, None),
            malformed,
            "an unreadable utilization text is a reading, never an omission"
        );
    }

    /// "Sent" means sent: a parsed value wins over the unreadable mark, the
    /// mark alone is a reading, and only neither is an absence.
    #[test]
    fn a_sent_utilization_is_parsed_unreadable_or_absent_never_zero() {
        assert_eq!(
            SentUtilization::of(Some(0.4), false),
            SentUtilization::Parsed(0.4)
        );
        assert_eq!(
            SentUtilization::of(Some(0.4), true),
            SentUtilization::Parsed(0.4)
        );
        assert_eq!(SentUtilization::of(None, true), SentUtilization::Unreadable);
        assert_eq!(SentUtilization::of(None, false), SentUtilization::Absent);
        assert_eq!(SentUtilization::Parsed(0.0).finite(), Some(0.0));
        for no_number in [
            SentUtilization::Parsed(f64::NAN),
            SentUtilization::Parsed(f64::INFINITY),
            SentUtilization::Unreadable,
            SentUtilization::Absent,
        ] {
            assert_eq!(no_number.finite(), None, "{no_number:?}");
        }
    }

    /// The slot's status is the PROVIDER's word, read from the raw sample
    /// alone: the Anthropic `…-5h-status` / `…-7d-status` headers, and
    /// nothing for a dialect whose grammar sends no per-slot status — the
    /// Codex `reached_type` is an account-level signal, never a slot status.
    ///
    /// SABOTAGE ARM: map `RawMeterSamples::Codex` to its `reached_type` in
    /// `anthropic_header` and the Codex leg reds.
    #[test]
    fn the_provider_status_is_read_from_the_raw_sample_alone() {
        let anthropic = RawMeterSamples::Anthropic {
            headers: vec![
                (
                    "anthropic-ratelimit-unified-5h-status".to_owned(),
                    "allowed_warning".to_owned(),
                ),
                (
                    "anthropic-ratelimit-unified-7d-status".to_owned(),
                    "rejected".to_owned(),
                ),
            ],
        };
        assert_eq!(anthropic.provider_status_5h(), Some("allowed_warning"));
        assert_eq!(anthropic.provider_status_7d(), Some("rejected"));
        let silent = RawMeterSamples::Anthropic {
            headers: vec![(
                "anthropic-ratelimit-unified-status".to_owned(),
                "rejected".to_owned(),
            )],
        };
        assert_eq!(
            (silent.provider_status_5h(), silent.provider_status_7d()),
            (None, None),
            "the windowless status is no slot's status"
        );
        let codex = RawMeterSamples::Codex {
            source: CodexTransport::Header,
            primary: None,
            secondary: None,
            reached_type: Some("rate_limit_reached".to_owned()),
        };
        let wham = RawMeterSamples::Wham {
            plan_type: Some("pro".to_owned()),
            primary: None,
            secondary: None,
            limit_reached: Some(true),
        };
        let kimi = RawMeterSamples::Kimi {
            level: None,
            weekly: None,
            limits: Vec::new(),
            parallel_limit_text: None,
        };
        for raw in [codex, wham, kimi] {
            assert_eq!(
                (raw.provider_status_5h(), raw.provider_status_7d()),
                (None, None),
                "{raw:?} sends no per-slot status"
            );
        }
    }

    /// Every capture's dialect and transport are read from its raw sample —
    /// the one provider-native identity it carries — and never from its unit
    /// or its pool: a request-denominated update is not thereby Kimi, and a
    /// `claude` pool label is not thereby Anthropic.
    ///
    /// SABOTAGE ARM: map `RawMeterSamples::Wham` to `ObservationProvider::Kimi`
    /// (or `ObservationSource::Header`) and the `/wham` leg reds.
    #[test]
    fn the_dialect_and_the_source_come_from_the_raw_sample_alone() {
        let window = |text: &str| CodexRawWindow {
            used_percent_text: text.to_owned(),
            text_kind: DecimalTextKind::ExactText,
            window_minutes: Some(300),
            window_secs: None,
            reset_at: None,
            reset_after_secs: None,
        };
        let samples = [
            (
                RawMeterSamples::Anthropic {
                    headers: vec![(
                        "anthropic-ratelimit-unified-5h-utilization".to_owned(),
                        "0.0107".to_owned(),
                    )],
                },
                ObservationProvider::Anthropic,
                ObservationSource::Header,
            ),
            (
                RawMeterSamples::Codex {
                    source: CodexTransport::Header,
                    primary: Some(window("1.07")),
                    secondary: None,
                    reached_type: None,
                },
                ObservationProvider::Codex,
                ObservationSource::Header,
            ),
            (
                RawMeterSamples::Codex {
                    source: CodexTransport::Sse,
                    primary: None,
                    secondary: None,
                    reached_type: None,
                },
                ObservationProvider::Codex,
                ObservationSource::Sse,
            ),
            (
                RawMeterSamples::Wham {
                    plan_type: Some("pro".to_owned()),
                    primary: None,
                    secondary: None,
                    limit_reached: None,
                },
                ObservationProvider::Codex,
                ObservationSource::ResourcePoll,
            ),
            (
                RawMeterSamples::Kimi {
                    level: None,
                    weekly: None,
                    limits: Vec::new(),
                    parallel_limit_text: None,
                },
                ObservationProvider::Kimi,
                ObservationSource::KimiUsages,
            ),
        ];
        for (raw, provider, source) in samples {
            assert_eq!(
                (raw.provider(), raw.source()),
                (provider, source),
                "{raw:?}"
            );
            // Neither the unit nor the pool label moves either one.
            for unit in [ObservationUnit::Percent, ObservationUnit::Requests] {
                let observation = QuotaObservation::capture(
                    "acct",
                    None,
                    "claude",
                    None,
                    unit,
                    SlotEvidence::Omitted,
                    SlotEvidence::Omitted,
                    raw.clone(),
                );
                assert_eq!(observation.schema_version, 1);
                assert_eq!(
                    (observation.provider, observation.source),
                    (provider, source),
                    "{raw:?} under {unit:?}"
                );
                assert_eq!(observation.raw, raw, "the sample rides the capture whole");
                assert_eq!(observation.observed_ms, None, "no clock is never 0");
                assert_eq!(
                    observation.physical_account, None,
                    "no physical reference held is unresolved, never a guess"
                );
            }
        }
    }

    /// The physical-account reference (PRD §6): its confidence is the key's
    /// rank, its labels are the platform's closed snake_case vocabulary, and
    /// a shared reading names every alias once, sorted — and a reading
    /// applied to no alias is no reference at all.
    #[test]
    fn a_physical_reference_carries_its_rank_and_every_alias_once() {
        let codex = PhysicalAccountKey::CodexCredential("codex-0123456789abcdef01234567".into());
        let shared = PhysicalAccountRef::shared(
            codex.clone(),
            [
                "codex/b".to_owned(),
                "codex/a".to_owned(),
                "codex/b".to_owned(),
            ],
        )
        .expect("two aliases");
        assert_eq!(shared.aliases, ["codex/a", "codex/b"]);
        assert_eq!(shared.confidence(), KeyRank::Authority);
        assert_eq!(
            (shared.kind_label(), shared.confidence_label()),
            ("codex_credential", "authority")
        );
        assert_eq!(PhysicalAccountRef::shared(codex, Vec::new()), None);

        let witness = PhysicalAccountKey::anthropic_email_witness("Owner@Example.test")
            .expect("a non-empty email yields a witness key");
        let single = PhysicalAccountRef::single(witness, "claude/a");
        assert_eq!(single.aliases, ["claude/a"]);
        assert_eq!(
            (single.kind_label(), single.confidence_label()),
            ("anthropic_email_witness", "witness"),
            "an email witness is never authority"
        );
        let kimi = PhysicalAccountRef::single(
            PhysicalAccountKey::kimi_user_id("kimi-user-1").expect("an id"),
            "kimi/a",
        );
        assert_eq!(
            (kimi.kind_label(), kimi.confidence_label()),
            ("kimi_user_id", "authority")
        );
        for label in [
            shared.kind_label(),
            single.kind_label(),
            kimi.kind_label(),
            key_rank_label(KeyRank::Authority),
            key_rank_label(KeyRank::Witness),
        ] {
            assert!(
                label.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{label} is not snake_case"
            );
        }
    }
}
