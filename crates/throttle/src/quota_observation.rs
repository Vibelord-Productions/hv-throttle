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
//! The contract types live in `hv_contracts::usage` (HVT-EDGE-03) and the key
//! they name in `hv_contracts::account_identity`; this module re-exports every
//! public type at its old path. The sink, its seam status and the capture
//! contract below stay here, beside the store that drives them.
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
//! reference and confidence: a
//! [`PhysicalAccountKey`](crate::account_identity::PhysicalAccountKey)
//! (kind + value: a credential digest or a provider id, never credential
//! material) whose
//! [`KeyRank`](crate::account_identity::KeyRank) is the confidence, plus every alias account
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

pub use hv_contracts::usage::{
    key_rank_label, physical_key_kind_label, CodexRawWindow, CodexTransport, DecimalTextKind,
    KimiRawDetail, KimiRawLimit, ObservationProvider, ObservationSource, ObservationUnit,
    PhysicalAccountRef, QuotaObservation, RawMeterSamples, SentUtilization, SlotEvidence,
    UnreadableUtilization, WhamRawWindow, QUOTA_OBSERVATION_SCHEMA_VERSION,
};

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
