//! Usage observation types: `QuotaObservation` v1 (HVT-EDGE-03; SEC-01,
//! subscription-economics decision D1; DM-QUOTA-OBSERVATION).
//!
//! The type half of the donor's `quota_observation.rs` (port-architecture
//! throttle-edge.md §4.1, the `quota_observation.rs` row), moved
//! behaviour-preserving: [`QUOTA_OBSERVATION_SCHEMA_VERSION`], the closed
//! [`ObservationSource`], [`ObservationProvider`] and [`ObservationUnit`]
//! vocabularies, what one transport sent for one normalized slot
//! ([`SentUtilization`], [`UnreadableUtilization`], [`SlotEvidence`]), the raw
//! per-dialect meter samples ([`RawMeterSamples`] and its windows), the
//! physical-account reference ([`PhysicalAccountRef`]) with its wire labels,
//! and the [`QuotaObservation`] record with its pure constructor. The physical
//! key it names is [`crate::account_identity::PhysicalAccountKey`].
//!
//! The capture point (`StateStore::update_rate_limits_at_inner`), the delivery
//! sink and the seam status stay in `throttle::quota_observation`, whose module
//! docs hold the capture contract and its known limits; it re-exports every
//! public item of this module at its old path.
//!
//! An observation is measurement evidence, never routing authority, and an
//! unknown value stays `None`: never `0`, never the previous record's value or
//! stamp. These types carry no serde derive. The wire is the platform's
//! `usage.quota_observations` shape (migration 0054), which the RC producer
//! builds from a record and the closed labels here.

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
    /// not captured (`throttle::quota_observation` module docs, "Known
    /// limits in E1").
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

    /// A representative v1 record, built as the `/wham/usage` producer builds
    /// one, pins the contract the RC producer posts: schema version `1` and the
    /// closed labels of its provider, source, unit and physical reference.
    /// The record carries no serde derive (module docs), so this pins the
    /// version and the labels themselves; a changed version or label is a wire
    /// change, never a refactor.
    #[test]
    fn a_representative_record_pins_the_v1_version_and_its_wire_labels() {
        assert_eq!(QUOTA_OBSERVATION_SCHEMA_VERSION, 1);
        let window = |text: &str, seconds: i64| WhamRawWindow {
            used_percent_text: text.to_owned(),
            text_kind: DecimalTextKind::F64RoundTrip,
            limit_window_seconds: Some(seconds),
            reset_at: Some(1_762_578_000),
            reset_after_seconds: Some(3_600),
        };
        let raw = RawMeterSamples::Wham {
            plan_type: Some("pro".to_owned()),
            primary: Some(window("12.5", 18_000)),
            secondary: Some(window("40", 604_800)),
            limit_reached: Some(false),
        };
        let physical = PhysicalAccountRef::shared(
            PhysicalAccountKey::CodexCredential("codex-00112233445566778899aabb".into()),
            ["codex/b".to_owned(), "codex/a".to_owned()],
        )
        .expect("two aliases");
        let observation = QuotaObservation::capture(
            "codex/a",
            Some(physical),
            "codex",
            Some(1_762_574_400_000),
            ObservationUnit::Percent,
            SlotEvidence::from_window(SentUtilization::Parsed(0.125), Some(1_762_578_000), None),
            SlotEvidence::from_window(SentUtilization::Absent, None, None),
            raw.clone(),
        );
        let reference = observation
            .physical_account
            .as_ref()
            .expect("the producer held the key");
        assert_eq!(
            (
                observation.schema_version,
                observation.provider.as_str(),
                observation.source.as_str(),
                observation.unit.as_str(),
                reference.kind_label(),
                reference.confidence_label(),
            ),
            (
                1,
                "codex",
                "resource_poll",
                "percent",
                "codex_credential",
                "authority"
            )
        );
        assert_eq!(
            (observation.account.as_str(), observation.pool.as_str()),
            ("codex/a", "codex")
        );
        assert_eq!(reference.aliases, ["codex/a", "codex/b"]);
        assert_eq!(observation.observed_ms, Some(1_762_574_400_000));
        assert_eq!(
            observation.five_hour,
            SlotEvidence::Reported {
                utilization: Some(0.125),
                normalized_reset: Some(1_762_578_000),
                provider_status: None,
            }
        );
        assert!(observation.seven_day.is_omitted());
        assert_eq!(observation.raw, raw, "the sample rides the record whole");
    }
}
