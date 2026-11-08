//! Compact idempotent actuator events (SM1a item 1) and their bounded codec.
//!
//! Mechanisms ported from the frozen `feat/reconciler-phase2-build @ 8783b61f`
//! protocol crate and re-expressed over the actuator vocabulary:
//!
//! * **Validate-before-encode.** [`EngineEvent::new`] seals and validates;
//!   [`encode_frame`]/[`encode_event`] re-validate so an unchecked value can
//!   never reach durable bytes.
//! * **Frame-length-checked codec.** [`FrameHeader::parse`] bounds the payload
//!   length from the 4-byte big-endian prefix BEFORE any payload allocation;
//!   [`decode_frame`] then requires the exact declared length.
//! * **Frozen size/cardinality bounds.** Identifier, short-text, event, frame,
//!   affected-key, and quarantine ceilings are compile-time constants imported
//!   by both the store and its tests — one set of numbers, never a
//!   persuasive-but-inert copy.
//! * **Content-derived idempotency keys.** [`EngineEvent::seal`] derives
//!   `payload_sha256` from the canonical encoding and `event_id` from
//!   (source role, incarnation, sequence, payload digest); a replay is
//!   recognizable by identity, and the same sequence with different content is
//!   a provenance conflict, never a duplicate.
//! * **Unknown is not zero** (defect class §3.1.13): [`ObservedU64`] keeps
//!   uninspected / provider-omitted / observed states structurally distinct,
//!   and validation refuses an omitted state that smuggles a value.
//!
//! No I/O, no clocks, no SQLite here: times are inputs ([`EventTimes`]), and
//! the durable half lives in [`super::store`].

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Incompatible field meaning requires a version bump. Field shapes are
/// append-only within one version.
pub const ENGINE_PROTOCOL_VERSION: u32 = 1;

/// Hard frame ceiling checked from the length prefix before any allocation.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
/// An encoded event leaves room in its enclosing frame for envelope data.
pub const MAX_EVENT_BYTES: usize = 192 * 1024;
/// Bounded identifier strings are metadata identifiers, never prompts,
/// bodies, credentials, headers, or arbitrary JSON.
pub const MAX_ID_BYTES: usize = 512;
/// Bounded short free-text (reason strings and the like).
pub const MAX_SHORT_TEXT_BYTES: usize = 2 * 1024;
/// Affected-key (future dirty-key) cardinality ceiling per event.
pub const MAX_AFFECTED_KEYS_PER_EVENT: usize = 32;
/// Per-source quarantine ceiling: at most this many out-of-order events may
/// wait for gap repair before the source fails closed.
pub const MAX_QUARANTINED_EVENTS_PER_SOURCE: usize = 64;

/// Producer identity. A restarted producer takes a fresh incarnation so its
/// sequence space can restart at 1 without colliding with its predecessor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSource {
    pub role: String,
    pub incarnation: String,
    pub binary_version: String,
}

/// Producer-supplied clock observations for one event. Wall event time is
/// optional because some live paths observe only process-monotonic lifecycle
/// positions; ingest wall time is always required. Clocks are inputs (A11) —
/// the engine never samples one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventTimes {
    pub event_wall_ms: Option<u64>,
    pub event_mono_ms: Option<u64>,
    pub ingest_wall_ms: u64,
}

/// Whether a provider-side numeric fact was actually observed. Ported
/// mechanism: absence of evidence is structurally distinct from an observed
/// numeric zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvidenceState {
    /// The carrying boundary was never inspected.
    Uninspected,
    /// The boundary was inspected and the provider structurally omitted the
    /// field.
    ProviderOmitted,
    /// The provider reported a numeric value (which may be a real zero).
    Observed,
}

/// An unknown/omitted-vs-observed u64. `value` must be present exactly when
/// `state` is [`EvidenceState::Observed`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedU64 {
    pub state: EvidenceState,
    pub value: Option<u64>,
    /// Bounded provenance label (e.g. the normalized header family), never
    /// provider body text.
    pub source: String,
}

impl ObservedU64 {
    pub fn observed(value: u64, source: impl Into<String>) -> Self {
        Self {
            state: EvidenceState::Observed,
            value: Some(value),
            source: source.into(),
        }
    }

    pub fn provider_omitted(source: impl Into<String>) -> Self {
        Self {
            state: EvidenceState::ProviderOmitted,
            value: None,
            source: source.into(),
        }
    }

    pub fn uninspected() -> Self {
        Self {
            state: EvidenceState::Uninspected,
            value: None,
            source: String::new(),
        }
    }

    fn validate(&self, field: &'static str) -> Result<(), EventError> {
        match (self.state, self.value) {
            (EvidenceState::Observed, Some(_)) => {}
            (EvidenceState::Observed, None) => {
                return Err(EventError::InvalidObservedValue(field));
            }
            (_, Some(_)) => return Err(EventError::InvalidObservedValue(field)),
            (_, None) => {}
        }
        if self.state == EvidenceState::Uninspected {
            if !self.source.is_empty() {
                return Err(EventError::InvalidObservedValue(field));
            }
        } else {
            bounded_nonempty(field, &self.source, MAX_ID_BYTES)?;
        }
        Ok(())
    }
}

/// The actuator's normalized provider window families (legacy
/// `RateLimitInfo` vocabulary; Codex duration-declared windows normalize into
/// the same two semantic families at the provider seam).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WindowKind {
    FiveHour,
    SevenDay,
}

/// Provider-declared window disposition, kept verbatim-normalized: `Unknown`
/// is what an uninspected/unparseable status stays as — it never defaults to
/// `Allowed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WindowStatus {
    Unknown,
    Allowed,
    Exhausted,
    Rejected,
}

/// One normalized provider window observation for one physical account —
/// the compact form of what `StateStore::update_rate_limits` consumes,
/// carrying the 0.3.2-A per-window freshness stamp.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProviderObservationPayload {
    pub account: String,
    /// Canonical pool id (`claude` | `codex` | `kimi`), never a raw provider
    /// alias.
    pub provider: String,
    pub window: WindowKind,
    /// Provider-declared utilization, surfaced verbatim like the legacy fold
    /// stores it (finite, but NOT range-bound: the production exhaustion
    /// envelope carries values at or above 1.0 — DEF-604); absent when the
    /// provider omitted it.
    pub utilization: Option<f64>,
    pub reset_wall_ms: Option<u64>,
    pub status: WindowStatus,
    /// Provider quota units under the window's declared accounting basis.
    pub quota_units: ObservedU64,
    /// When the transport REPORTED this window (0.3.2-A D4 freshness stamp).
    pub observed_wall_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BenchEdgeKind {
    Benched,
    Unbenched,
}

/// An edge-triggered bench/clear fact (`ExhaustionEdge` vocabulary): a window
/// flipped between fresh and exhausted for an account, or a model-family
/// cooldown opened/closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchEdgePayload {
    pub account: String,
    pub provider: String,
    /// `None` = account-wide window bench; `Some` = model-family cooldown.
    pub family: Option<String>,
    pub window: WindowKind,
    pub edge: BenchEdgeKind,
    pub reset_wall_ms: Option<u64>,
}

/// A provider window reset boundary was reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowRollPayload {
    pub account: String,
    pub provider: String,
    pub window: WindowKind,
    pub reset_wall_ms: u64,
}

/// A local cooldown reached its expiry (B2c turns these into durable timers;
/// the event records the fact, not a scan).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownExpiryPayload {
    pub account: String,
    pub provider: String,
    pub family: Option<String>,
    pub expires_wall_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountChange {
    Added,
    Removed,
}

/// An account entered or left the actuator's routable set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLifecyclePayload {
    pub account: String,
    pub provider: String,
    pub change: AccountChange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TeamPermitKind {
    Granted,
    Renewed,
    Released,
    Expired,
}

/// A team permit lifecycle fact (broker-attributed team/actor identity).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamPermitPayload {
    pub team: String,
    pub actor: String,
    pub permit: TeamPermitKind,
}

/// The actuator event vocabulary (SM1a item 1). The kind IS the variant:
/// unlike the frozen wire shape there is no separate kind tag to disagree
/// with the payload.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum EnginePayload {
    ProviderObservation(ProviderObservationPayload),
    BenchEdge(BenchEdgePayload),
    WindowRoll(WindowRollPayload),
    CooldownExpiry(CooldownExpiryPayload),
    AccountLifecycle(AccountLifecyclePayload),
    TeamPermit(TeamPermitPayload),
}

impl EnginePayload {
    /// Stable bounded label persisted in the store's `event_kind` column.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::ProviderObservation(_) => "provider-observation",
            Self::BenchEdge(_) => "bench-edge",
            Self::WindowRoll(_) => "window-roll",
            Self::CooldownExpiry(_) => "cooldown-expiry",
            Self::AccountLifecycle(_) => "account-lifecycle",
            Self::TeamPermit(_) => "team-permit",
        }
    }
}

/// A keyed-reducer address this event touches (B2b's durable dirty-key
/// vocabulary). Deduplicated and bounded per event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedKey {
    pub kind: String,
    pub canonical_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventError {
    ProtocolVersion { actual: u32 },
    EventVersion { actual: u32 },
    Missing(&'static str),
    Empty(&'static str),
    TooLong(&'static str),
    TooMany(&'static str),
    InvalidObservedValue(&'static str),
    InvalidUtilization,
    Checksum,
    Oversized { actual: usize, maximum: usize },
}

impl std::fmt::Display for EventError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProtocolVersion { actual } => {
                write!(formatter, "unsupported engine protocol version {actual}")
            }
            Self::EventVersion { actual } => {
                write!(formatter, "unsupported engine event version {actual}")
            }
            Self::Missing(field) => write!(formatter, "missing engine-event field {field}"),
            Self::Empty(field) => write!(formatter, "empty engine-event field {field}"),
            Self::TooLong(field) => {
                write!(formatter, "engine-event field {field} exceeds its bound")
            }
            Self::TooMany(field) => {
                write!(
                    formatter,
                    "engine-event collection {field} exceeds its bound"
                )
            }
            Self::InvalidObservedValue(field) => write!(
                formatter,
                "engine-event evidence {field} confuses unknown/omitted with observed numeric data"
            ),
            Self::InvalidUtilization => {
                formatter.write_str("provider utilization is not a finite number")
            }
            Self::Checksum => formatter.write_str("engine-event content digest mismatch"),
            Self::Oversized { actual, maximum } => write!(
                formatter,
                "engine event is {actual} bytes; maximum is {maximum}"
            ),
        }
    }
}

impl std::error::Error for EventError {}

/// One compact, idempotent, write-once actuator event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EngineEvent {
    pub protocol_version: u32,
    pub source: EventSource,
    /// Per-(role, incarnation) sequence, starting at 1, gapless from the
    /// producer's perspective; the store quarantines and repairs observed
    /// gaps.
    pub source_sequence: u64,
    /// Content-derived identity: hex SHA-256 over (role, incarnation,
    /// sequence, payload digest). The write-once idempotency key.
    pub event_id: String,
    pub event_version: u32,
    pub event_wall_ms: Option<u64>,
    pub event_mono_ms: Option<u64>,
    pub ingest_wall_ms: u64,
    pub affected_keys: Vec<AffectedKey>,
    /// Hex SHA-256 over the canonical encoding with both digest fields
    /// cleared.
    pub payload_sha256: String,
    pub payload: EnginePayload,
}

impl EngineEvent {
    /// Construct, seal, and validate one event. This is the only sanctioned
    /// constructor: an unsealed or unvalidated event cannot reach the codec
    /// or the store without failing their own re-validation.
    pub fn new(
        source: EventSource,
        source_sequence: u64,
        times: EventTimes,
        affected_keys: Vec<AffectedKey>,
        payload: EnginePayload,
    ) -> Result<Self, EventError> {
        let mut event = Self {
            protocol_version: ENGINE_PROTOCOL_VERSION,
            source,
            source_sequence,
            event_id: String::new(),
            event_version: 1,
            event_wall_ms: times.event_wall_ms,
            event_mono_ms: times.event_mono_ms,
            ingest_wall_ms: times.ingest_wall_ms,
            affected_keys,
            payload_sha256: String::new(),
            payload,
        };
        event.seal();
        event.validate()?;
        Ok(event)
    }

    /// Recompute both content digests. Ported sealing shape: the payload
    /// digest covers the canonical encoding with the digest fields cleared,
    /// and the event id binds (source role, incarnation, sequence) to that
    /// digest.
    pub fn seal(&mut self) {
        self.payload_sha256.clear();
        self.event_id.clear();
        let digest = Sha256::digest(
            serde_json::to_vec(self).expect("engine event serialization is infallible"),
        );
        self.payload_sha256 = hex(&digest);
        let mut identity = Sha256::new();
        identity.update(self.source.role.as_bytes());
        identity.update([0]);
        identity.update(self.source.incarnation.as_bytes());
        identity.update(self.source_sequence.to_be_bytes());
        identity.update(digest);
        self.event_id = hex(&identity.finalize());
    }

    pub fn validate(&self) -> Result<(), EventError> {
        if self.protocol_version != ENGINE_PROTOCOL_VERSION {
            return Err(EventError::ProtocolVersion {
                actual: self.protocol_version,
            });
        }
        if self.event_version != 1 {
            return Err(EventError::EventVersion {
                actual: self.event_version,
            });
        }
        if self.source_sequence == 0 {
            return Err(EventError::Missing("source_sequence"));
        }
        if self.ingest_wall_ms == 0 {
            return Err(EventError::Missing("ingest_wall_ms"));
        }
        if self.event_wall_ms.is_none() && self.event_mono_ms.is_none() {
            return Err(EventError::Missing("event_time"));
        }
        bounded_nonempty("source.role", &self.source.role, MAX_ID_BYTES)?;
        bounded_nonempty("source.incarnation", &self.source.incarnation, MAX_ID_BYTES)?;
        bounded_nonempty(
            "source.binary_version",
            &self.source.binary_version,
            MAX_ID_BYTES,
        )?;
        if self.event_id.len() != 64 || !is_lower_hex(&self.event_id) {
            return Err(EventError::Missing("event_id"));
        }
        if self.payload_sha256.len() != 64 || !is_lower_hex(&self.payload_sha256) {
            return Err(EventError::Missing("payload_sha256"));
        }
        if self.affected_keys.is_empty() {
            return Err(EventError::Missing("affected_keys"));
        }
        if self.affected_keys.len() > MAX_AFFECTED_KEYS_PER_EVENT {
            return Err(EventError::TooMany("affected_keys"));
        }
        let mut identities = std::collections::BTreeSet::new();
        for key in &self.affected_keys {
            bounded_nonempty("affected_key.kind", &key.kind, MAX_ID_BYTES)?;
            bounded_nonempty("affected_key.canonical_id", &key.canonical_id, MAX_ID_BYTES)?;
            if !identities.insert((key.kind.as_str(), key.canonical_id.as_str())) {
                return Err(EventError::InvalidObservedValue("duplicate_affected_key"));
            }
        }
        validate_payload(&self.payload)?;

        // Checksum: re-seal a clone and require identity. A mutated payload
        // under a retained event id is detected here, before the store's
        // provenance-conflict check ever sees it.
        let mut unsealed = self.clone();
        unsealed.seal();
        if unsealed.event_id != self.event_id || unsealed.payload_sha256 != self.payload_sha256 {
            return Err(EventError::Checksum);
        }
        let encoded_len = serde_json::to_vec(self)
            .expect("engine event serialization is infallible")
            .len();
        if encoded_len > MAX_EVENT_BYTES {
            return Err(EventError::Oversized {
                actual: encoded_len,
                maximum: MAX_EVENT_BYTES,
            });
        }
        Ok(())
    }
}

fn validate_payload(payload: &EnginePayload) -> Result<(), EventError> {
    match payload {
        EnginePayload::ProviderObservation(value) => {
            bounded_nonempty("provider_observation.account", &value.account, MAX_ID_BYTES)?;
            bounded_nonempty(
                "provider_observation.provider",
                &value.provider,
                MAX_ID_BYTES,
            )?;
            // DEF-604: the engine must accept EXACTLY what the legacy fold
            // stores. Anthropic's production exhaustion envelope is
            // status=rejected with a finite utilization AT OR ABOVE 1.0
            // (`RateLimitInfo::window_is_exhausted`; `parse_anthropic`
            // surfaces the header verbatim, no clamping), so any finite value
            // is valid evidence — a 0..=1 range refusal here latched a
            // permanent fault on the first over-full observation and, because
            // the record persists in state.json, refused every subsequent
            // attach. Non-finite stays refused: serde_json cannot round-trip
            // it (the sealed checksum breaks at decode — the DEF-603 family),
            // and the shared upstream scrub (`update_rate_limits_at_inner`)
            // maps it to structural absence before either substrate stores
            // it, so this arm is a backstop, never a live refusal.
            if let Some(utilization) = value.utilization {
                if !utilization.is_finite() {
                    return Err(EventError::InvalidUtilization);
                }
            }
            value
                .quota_units
                .validate("provider_observation.quota_units")?;
            if value.observed_wall_ms == 0 {
                return Err(EventError::Missing("provider_observation.observed_wall_ms"));
            }
        }
        EnginePayload::BenchEdge(value) => {
            bounded_nonempty("bench_edge.account", &value.account, MAX_ID_BYTES)?;
            bounded_nonempty("bench_edge.provider", &value.provider, MAX_ID_BYTES)?;
            bounded_optional("bench_edge.family", value.family.as_ref(), MAX_ID_BYTES)?;
        }
        EnginePayload::WindowRoll(value) => {
            bounded_nonempty("window_roll.account", &value.account, MAX_ID_BYTES)?;
            bounded_nonempty("window_roll.provider", &value.provider, MAX_ID_BYTES)?;
            if value.reset_wall_ms == 0 {
                return Err(EventError::Missing("window_roll.reset_wall_ms"));
            }
        }
        EnginePayload::CooldownExpiry(value) => {
            bounded_nonempty("cooldown_expiry.account", &value.account, MAX_ID_BYTES)?;
            bounded_nonempty("cooldown_expiry.provider", &value.provider, MAX_ID_BYTES)?;
            bounded_optional(
                "cooldown_expiry.family",
                value.family.as_ref(),
                MAX_ID_BYTES,
            )?;
            if value.expires_wall_ms == 0 {
                return Err(EventError::Missing("cooldown_expiry.expires_wall_ms"));
            }
        }
        EnginePayload::AccountLifecycle(value) => {
            bounded_nonempty("account_lifecycle.account", &value.account, MAX_ID_BYTES)?;
            bounded_nonempty("account_lifecycle.provider", &value.provider, MAX_ID_BYTES)?;
        }
        EnginePayload::TeamPermit(value) => {
            bounded_nonempty("team_permit.team", &value.team, MAX_ID_BYTES)?;
            bounded_nonempty("team_permit.actor", &value.actor, MAX_ID_BYTES)?;
        }
    }
    Ok(())
}

fn bounded_nonempty(field: &'static str, value: &str, maximum: usize) -> Result<(), EventError> {
    if value.is_empty() {
        Err(EventError::Empty(field))
    } else if value.len() > maximum {
        Err(EventError::TooLong(field))
    } else {
        Ok(())
    }
}

fn bounded_optional(
    field: &'static str,
    value: Option<&String>,
    maximum: usize,
) -> Result<(), EventError> {
    if let Some(value) = value {
        bounded_nonempty(field, value, maximum)?;
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ---------------------------------------------------------------------------
// Frame codec
// ---------------------------------------------------------------------------

const FRAME_HEADER_BYTES: usize = std::mem::size_of::<u32>();

/// A validated frame header. Reader code may allocate exactly `payload_len`
/// bytes only after constructing this value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    payload_len: usize,
}

impl FrameHeader {
    pub fn parse(bytes: [u8; FRAME_HEADER_BYTES]) -> Result<Self, FrameError> {
        let payload_len = u32::from_be_bytes(bytes) as usize;
        if payload_len == 0 {
            return Err(FrameError::Empty);
        }
        if payload_len > MAX_FRAME_BYTES {
            return Err(FrameError::Oversized {
                actual: payload_len,
                maximum: MAX_FRAME_BYTES,
            });
        }
        Ok(Self { payload_len })
    }

    pub fn payload_len(self) -> usize {
        self.payload_len
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    TruncatedHeader,
    Empty,
    Oversized { actual: usize, maximum: usize },
    LengthMismatch { declared: usize, actual: usize },
    Event(EventError),
    Decode,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TruncatedHeader => formatter.write_str("truncated engine frame header"),
            Self::Empty => formatter.write_str("empty engine frame"),
            Self::Oversized { actual, maximum } => {
                write!(
                    formatter,
                    "engine frame is {actual} bytes; maximum is {maximum}"
                )
            }
            Self::LengthMismatch { declared, actual } => write!(
                formatter,
                "engine frame declared {declared} bytes but carried {actual}"
            ),
            Self::Event(error) => write!(formatter, "invalid engine event: {error}"),
            Self::Decode => formatter.write_str("undecodable engine event bytes"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Encode one event's canonical bytes without a frame (the store's BLOB
/// shape). Validates before encoding.
pub fn encode_event(event: &EngineEvent) -> Result<Vec<u8>, EventError> {
    event.validate()?;
    Ok(serde_json::to_vec(event).expect("engine event serialization is infallible"))
}

/// Decode and validate one already length-bounded event. Callers must reject
/// an oversized buffer from its outer bound (frame prefix or column bound)
/// before handing bytes here.
pub fn decode_event(bytes: &[u8]) -> Result<EngineEvent, EventError> {
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(EventError::Oversized {
            actual: bytes.len(),
            maximum: MAX_EVENT_BYTES,
        });
    }
    let event: EngineEvent =
        serde_json::from_slice(bytes).map_err(|_| EventError::Missing("engine_event_bytes"))?;
    event.validate()?;
    Ok(event)
}

/// Encode one already validated event into a 32-bit big-endian length frame.
pub fn encode_frame(event: &EngineEvent) -> Result<Vec<u8>, FrameError> {
    let payload = encode_event(event).map_err(FrameError::Event)?;
    if payload.len() > MAX_EVENT_BYTES || payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::Oversized {
            actual: payload.len(),
            maximum: MAX_EVENT_BYTES.min(MAX_FRAME_BYTES),
        });
    }
    let payload_len = u32::try_from(payload.len()).map_err(|_| FrameError::Oversized {
        actual: payload.len(),
        maximum: MAX_FRAME_BYTES,
    })?;
    let mut frame = Vec::with_capacity(FRAME_HEADER_BYTES.saturating_add(payload.len()));
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decode one complete frame: header first (bounding allocation), then the
/// exact declared payload, then event validation.
pub fn decode_frame(frame: &[u8]) -> Result<EngineEvent, FrameError> {
    let header_bytes: [u8; FRAME_HEADER_BYTES] = frame
        .get(..FRAME_HEADER_BYTES)
        .ok_or(FrameError::TruncatedHeader)?
        .try_into()
        .map_err(|_| FrameError::TruncatedHeader)?;
    let header = FrameHeader::parse(header_bytes)?;
    if header.payload_len() > MAX_EVENT_BYTES {
        return Err(FrameError::Oversized {
            actual: header.payload_len(),
            maximum: MAX_EVENT_BYTES,
        });
    }
    let payload = frame
        .get(FRAME_HEADER_BYTES..)
        .ok_or(FrameError::LengthMismatch {
            declared: header.payload_len(),
            actual: 0,
        })?;
    if payload.len() != header.payload_len() {
        return Err(FrameError::LengthMismatch {
            declared: header.payload_len(),
            actual: payload.len(),
        });
    }
    decode_event(payload).map_err(|error| match error {
        EventError::Missing("engine_event_bytes") => FrameError::Decode,
        other => FrameError::Event(other),
    })
}
