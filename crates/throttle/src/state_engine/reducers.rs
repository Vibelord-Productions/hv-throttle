//! Keyed reducers (0.3.4-B2b / SM1b): typed bounded per-key materialized
//! state folded from the compact event spine, ported from the frozen
//! `feat/reconciler-phase2-build @ 8783b61f` materializer mechanisms
//! (`materializer/mod.rs` keyed state identity/decode discipline,
//! `windows.rs` bounded window/evidence semantics, checked arithmetic) and
//! re-expressed over the actuator vocabulary. The frozen branch's permit-plan
//! publication (`manifest.rs`/`plan_shards.rs`/`legacy_assembler.rs`) is
//! REJECTED by name: the proxy is the actuator; these reducers are its state
//! engine, never its master — nothing here emits a plan, a permit, or any
//! actuation artifact.
//!
//! Determinism is the contract: a reducer state is a pure fold of its key's
//! accepted events in acceptance-ordinal order. No clock is read (A11 — every
//! stamp is an event input), no map is iteration-order-unstable (`BTreeMap`
//! only), and floats are carried as `to_bits` images, so replaying the same
//! event sequence cold or incrementally produces BYTE-IDENTICAL state — the
//! differential replay gate in `tests/state_engine_differential.rs` holds
//! that as a red gate, not a tolerance.
//!
//! Hosting status: consumed by [`super::dirty`]'s durable page transaction,
//! hosted since the SM1e cutover (B2e) — the actuator's decision reads serve
//! from the committed reducer facts through `StateStore`'s engine projection,
//! and the legacy `src/state.rs` fold is retained as the comparable
//! differential twin these reducers stay proven against (until SM3,
//! operator-gated).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::state::RateLimitInfo;

use super::events::{
    AccountChange, AffectedKey, BenchEdgeKind, EngineEvent, EnginePayload,
    ProviderObservationPayload, TeamPermitKind, WindowKind, WindowStatus,
};

/// Incompatible fold-meaning changes require a bump (frozen pattern: stored
/// state from another algorithm version is never silently reinterpreted).
pub const REDUCER_ALGORITHM_VERSION: u32 = 1;

/// Hard bound on one serialized reducer state (ported constant).
pub const MAX_REDUCER_STATE_BYTES: usize = 64 * 1024;

/// Bounded per-key fold page consumed per dirty-work transaction (ported
/// constant): cost per claim is O(page), never O(backlog).
pub const REDUCER_EVENT_PAGE: usize = 128;

/// The durable consumer-cursor identity for the keyed-reducer consumer
/// (DEF-537 idiom: one named consumer, monotonic MAX-upsert watermark).
pub const KEYED_REDUCER_CONSUMER: &str = "keyed-reducers";

/// Reducer-key kind for one physical account's routing-relevant state.
pub const ACCOUNT_KEY_KIND: &str = "account";
/// Reducer-key kind for one team's permit accounting.
pub const TEAM_KEY_KIND: &str = "team";

/// Canonical account reducer key: `kind = "account"`,
/// `canonical_id = "<provider>/<account>"`.
pub fn account_key(provider: &str, account: &str) -> AffectedKey {
    AffectedKey {
        kind: ACCOUNT_KEY_KIND.to_owned(),
        canonical_id: format!("{provider}/{account}"),
    }
}

/// Canonical team reducer key.
pub fn team_key(team: &str) -> AffectedKey {
    AffectedKey {
        kind: TEAM_KEY_KIND.to_owned(),
        canonical_id: team.to_owned(),
    }
}

/// Normalize a verbatim provider window status string (the legacy
/// `RateLimitInfo.status_*` vocabulary) into the engine's event vocabulary.
/// Unknown spellings stay `Unknown` — never defaulted to `Allowed`.
pub fn normalize_window_status(status: Option<&str>) -> WindowStatus {
    match status {
        Some(value) if value.eq_ignore_ascii_case("allowed") => WindowStatus::Allowed,
        Some(value) if value.eq_ignore_ascii_case("rejected") => WindowStatus::Rejected,
        Some(value) if value.eq_ignore_ascii_case("exhausted") => WindowStatus::Exhausted,
        _ => WindowStatus::Unknown,
    }
}

/// The engine vocabulary mapped back to the verbatim spelling the production
/// exhaustion predicate (`RateLimitInfo::window_is_exhausted`) evaluates.
/// `Unknown` maps to absence, exactly like an unparsed status.
pub fn window_status_str(status: WindowStatus) -> Option<&'static str> {
    match status {
        WindowStatus::Unknown => None,
        WindowStatus::Allowed => Some("allowed"),
        WindowStatus::Exhausted => Some("exhausted"),
        WindowStatus::Rejected => Some("rejected"),
    }
}

/// Map one legacy-fold observation record into per-window engine payloads,
/// mirroring the production slot semantics of
/// `StateStore::update_rate_limits_at_inner` EXACTLY: a window slot the
/// transport structurally omits (no utilization, no reset, no status) emits
/// NO event — the reducer's carry-forward of its previous slot is the same
/// retention the legacy fold performs; a reported window — even util 0.0 —
/// replaces its slot wholly. Resets stay in the legacy epoch-second unit
/// times 1000 (lossless round trip).
pub fn provider_window_payloads(
    provider: &str,
    account: &str,
    info: &RateLimitInfo,
) -> Vec<ProviderObservationPayload> {
    let slot_absent = |util: Option<f64>, reset: Option<u64>, status: Option<&str>| {
        util.is_none() && reset.is_none() && status.is_none()
    };
    let mut payloads = Vec::new();
    if !slot_absent(
        info.utilization_5h,
        info.reset_5h,
        info.status_5h.as_deref(),
    ) {
        payloads.push(ProviderObservationPayload {
            account: account.to_owned(),
            provider: provider.to_owned(),
            window: WindowKind::FiveHour,
            utilization: info.utilization_5h,
            reset_wall_ms: info.reset_5h.map(|secs| secs.saturating_mul(1_000)),
            status: normalize_window_status(info.status_5h.as_deref()),
            quota_units: super::events::ObservedU64::uninspected(),
            observed_wall_ms: info
                .window_5h_updated_ms
                .filter(|&ms| ms != 0)
                .unwrap_or(info.updated_ms.max(1)),
        });
    }
    if !slot_absent(
        info.utilization_7d,
        info.reset_7d,
        info.status_7d.as_deref(),
    ) {
        payloads.push(ProviderObservationPayload {
            account: account.to_owned(),
            provider: provider.to_owned(),
            window: WindowKind::SevenDay,
            utilization: info.utilization_7d,
            reset_wall_ms: info.reset_7d.map(|secs| secs.saturating_mul(1_000)),
            status: normalize_window_status(info.status_7d.as_deref()),
            quota_units: super::events::ObservedU64::uninspected(),
            observed_wall_ms: info
                .window_7d_updated_ms
                .filter(|&ms| ms != 0)
                .unwrap_or(info.updated_ms.max(1)),
        });
    }
    payloads
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReduceError {
    /// Stored state carries an incompatible algorithm/schema version.
    StateVersion,
    /// Stored state does not match its durable identity row or digest.
    StateIdentity,
    /// Serialized state exceeds [`MAX_REDUCER_STATE_BYTES`].
    StateTooLarge,
    /// Undecodable stored state or event bytes.
    Decode,
    /// A counter overflowed checked arithmetic.
    ArithmeticOverflow,
    /// An event violated the fold's own ordering/shape contract.
    InvalidEvent(&'static str),
}

impl std::fmt::Display for ReduceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StateVersion => formatter.write_str("incompatible reducer state version"),
            Self::StateIdentity => formatter.write_str("reducer state identity mismatch"),
            Self::StateTooLarge => formatter.write_str("reducer state exceeds its byte bound"),
            Self::Decode => formatter.write_str("reducer state/event decode failure"),
            Self::ArithmeticOverflow => formatter.write_str("reducer checked arithmetic overflow"),
            Self::InvalidEvent(field) => write!(formatter, "invalid reducer event {field}"),
        }
    }
}

impl std::error::Error for ReduceError {}

pub(crate) fn checked_add(left: u64, right: u64) -> Result<u64, ReduceError> {
    left.checked_add(right)
        .ok_or(ReduceError::ArithmeticOverflow)
}

/// One provider window slot: the verbatim-normalized facts of the LAST
/// observation that reported this window. Replace-wholly semantics mirror the
/// legacy fold; carry-forward is the absence of a replacing event.
/// Utilization is stored as its bit image so the state is `Eq` and its
/// serialization deterministic.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSlot {
    pub utilization_bits: Option<u64>,
    pub reset_wall_ms: Option<u64>,
    pub status: Option<WindowStatus>,
    pub observed_wall_ms: u64,
    pub observation_count: u64,
}

impl WindowSlot {
    pub fn utilization(&self) -> Option<f64> {
        self.utilization_bits.map(f64::from_bits)
    }

    fn reported(&self) -> bool {
        self.observation_count > 0
    }
}

/// Per-window bench latch folded from edge-triggered `bench-edge` events
/// (the DEF-572 `ExhaustionEdge` vocabulary). `family` is empty for the
/// account-wide window bench.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchSlot {
    pub benched: bool,
    pub reset_wall_ms: Option<u64>,
    pub bench_count: u64,
    pub unbench_count: u64,
}

/// Per-window roll counters from `window-roll` events.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollSlot {
    pub count: u64,
    pub last_reset_wall_ms: u64,
}

/// Cooldown-expiry facts per model family (empty key = account-wide).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownSlot {
    pub expiry_count: u64,
    pub last_expires_wall_ms: u64,
}

/// Omitted-vs-zero-distinct evidence aggregate (ported mechanism; defect
/// class §3.1.13: only explicit observed zero counts as zero).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedAggregate {
    pub uninspected: u64,
    pub provider_omitted: u64,
    pub observed_zero: u64,
    pub observed_positive: u64,
    pub observed_sum: u64,
}

impl ObservedAggregate {
    fn apply(&mut self, value: &super::events::ObservedU64) -> Result<(), ReduceError> {
        match (value.state, value.value) {
            (super::events::EvidenceState::Uninspected, None) => {
                self.uninspected = checked_add(self.uninspected, 1)?;
            }
            (super::events::EvidenceState::ProviderOmitted, None) => {
                self.provider_omitted = checked_add(self.provider_omitted, 1)?;
            }
            (super::events::EvidenceState::Observed, Some(0)) => {
                self.observed_zero = checked_add(self.observed_zero, 1)?;
            }
            (super::events::EvidenceState::Observed, Some(observed)) => {
                self.observed_positive = checked_add(self.observed_positive, 1)?;
                self.observed_sum = checked_add(self.observed_sum, observed)?;
            }
            _ => return Err(ReduceError::InvalidEvent("observed_value")),
        }
        Ok(())
    }
}

/// Team permit accounting (active permits never go negative; an unmatched
/// release/expiry is counted, not clamped away — the frozen unmatched-terminal
/// pattern).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamPermitState {
    pub granted: u64,
    pub renewed: u64,
    pub released: u64,
    pub expired: u64,
    pub active: u64,
    pub unmatched_releases: u64,
}

/// Event-kind fold counters (every event a key consumed is accounted).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventKindCounts {
    pub provider_observation: u64,
    pub bench_edge: u64,
    pub window_roll: u64,
    pub cooldown_expiry: u64,
    pub account_lifecycle: u64,
    pub team_permit: u64,
}

/// One keyed reducer's typed bounded state: a deterministic fold of its
/// accepted events in acceptance-ordinal order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyedReducerState {
    pub schema_version: u32,
    pub algorithm_version: u32,
    pub reducer_kind: String,
    pub canonical_id: String,
    pub through_accepted_ordinal: u64,
    pub through_cursor: u64,
    pub input_event_count: u64,
    /// Chained input fingerprint: `sha256(domain || previous || event_id)`,
    /// hex. Cold and incremental replays of one sequence produce the same
    /// chain; a skipped or reordered fold breaks it.
    pub last_input_sha256: String,
    /// Provider window facts keyed by the engine window family.
    pub window_5h: WindowSlot,
    pub window_7d: WindowSlot,
    /// Bench latches keyed `"<window>"` or `"<window>/<family>"`.
    pub bench: BTreeMap<String, BenchSlot>,
    /// Roll counters keyed by window family label.
    pub rolls: BTreeMap<String, RollSlot>,
    /// Cooldown-expiry facts keyed by family (empty = account-wide).
    pub cooldowns: BTreeMap<String, CooldownSlot>,
    /// Present in the routable set (`account-lifecycle` fold).
    pub present: bool,
    pub lifecycle_transitions: u64,
    pub permits: TeamPermitState,
    pub quota_evidence: ObservedAggregate,
    pub counts: EventKindCounts,
}

const INPUT_CHAIN_DOMAIN: &[u8] = b"throttle.engine-reduce-chain/v1\0";

/// The empty-chain fingerprint (64 hex zeros), mirroring the frozen
/// zeroed-digest empty-state convention.
pub fn empty_input_chain() -> String {
    "0".repeat(64)
}

pub(crate) fn window_label(window: WindowKind) -> &'static str {
    match window {
        WindowKind::FiveHour => "5h",
        WindowKind::SevenDay => "7d",
    }
}

impl KeyedReducerState {
    /// The empty state for a key (the cold-fold starting point).
    pub fn empty(kind: &str, canonical_id: &str) -> Self {
        Self {
            schema_version: 1,
            algorithm_version: REDUCER_ALGORITHM_VERSION,
            reducer_kind: kind.to_owned(),
            canonical_id: canonical_id.to_owned(),
            through_accepted_ordinal: 0,
            through_cursor: 0,
            input_event_count: 0,
            last_input_sha256: empty_input_chain(),
            window_5h: WindowSlot::default(),
            window_7d: WindowSlot::default(),
            bench: BTreeMap::new(),
            rolls: BTreeMap::new(),
            cooldowns: BTreeMap::new(),
            present: false,
            lifecycle_transitions: 0,
            permits: TeamPermitState::default(),
            quota_evidence: ObservedAggregate::default(),
            counts: EventKindCounts::default(),
        }
    }

    /// Decode a stored state and verify its identity against the durable row
    /// fields (frozen decode discipline: version, key identity, watermarks,
    /// and count must all agree or the row is refused, never reinterpreted).
    #[allow(clippy::too_many_arguments)]
    pub fn decode(
        kind: &str,
        canonical_id: &str,
        algorithm_version: u32,
        through_accepted_ordinal: u64,
        through_cursor: u64,
        applied_event_count: u64,
        last_input_sha256: &str,
        state_bytes: &[u8],
    ) -> Result<Self, ReduceError> {
        if algorithm_version != REDUCER_ALGORITHM_VERSION {
            return Err(ReduceError::StateVersion);
        }
        let state: Self = serde_json::from_slice(state_bytes).map_err(|_| ReduceError::Decode)?;
        if state.schema_version != 1 || state.algorithm_version != REDUCER_ALGORITHM_VERSION {
            return Err(ReduceError::StateVersion);
        }
        if state.reducer_kind != kind
            || state.canonical_id != canonical_id
            || state.through_accepted_ordinal != through_accepted_ordinal
            || state.through_cursor != through_cursor
            || state.input_event_count != applied_event_count
            || state.last_input_sha256 != last_input_sha256
        {
            return Err(ReduceError::StateIdentity);
        }
        Ok(state)
    }

    /// Serialize; refuse an oversized state (ported byte bound).
    pub fn encode(&self) -> Result<Vec<u8>, ReduceError> {
        let bytes = serde_json::to_vec(self).map_err(|_| ReduceError::Decode)?;
        if bytes.is_empty() || bytes.len() > MAX_REDUCER_STATE_BYTES {
            return Err(ReduceError::StateTooLarge);
        }
        Ok(bytes)
    }

    /// Fold ONE accepted event at its acceptance ordinal. Ordinals must be
    /// strictly increasing per key — a replayed or reordered ordinal is a
    /// contract violation, not a tolerated duplicate.
    pub fn apply(
        &mut self,
        accepted_ordinal: u64,
        cursor: u64,
        event: &EngineEvent,
    ) -> Result<(), ReduceError> {
        if accepted_ordinal == 0 || accepted_ordinal <= self.through_accepted_ordinal {
            return Err(ReduceError::InvalidEvent("accepted_ordinal"));
        }
        match &event.payload {
            EnginePayload::ProviderObservation(payload) => {
                self.counts.provider_observation =
                    checked_add(self.counts.provider_observation, 1)?;
                let slot = match payload.window {
                    WindowKind::FiveHour => &mut self.window_5h,
                    WindowKind::SevenDay => &mut self.window_7d,
                };
                let observation_count = checked_add(slot.observation_count, 1)?;
                *slot = WindowSlot {
                    utilization_bits: payload.utilization.map(f64::to_bits),
                    reset_wall_ms: payload.reset_wall_ms,
                    status: Some(payload.status),
                    observed_wall_ms: payload.observed_wall_ms,
                    observation_count,
                };
                self.quota_evidence.apply(&payload.quota_units)?;
            }
            EnginePayload::BenchEdge(payload) => {
                self.counts.bench_edge = checked_add(self.counts.bench_edge, 1)?;
                let label = match &payload.family {
                    Some(family) => format!("{}/{family}", window_label(payload.window)),
                    None => window_label(payload.window).to_owned(),
                };
                let slot = self.bench.entry(label).or_default();
                match payload.edge {
                    BenchEdgeKind::Benched => {
                        slot.benched = true;
                        slot.reset_wall_ms = payload.reset_wall_ms;
                        slot.bench_count = checked_add(slot.bench_count, 1)?;
                    }
                    BenchEdgeKind::Unbenched => {
                        slot.benched = false;
                        slot.reset_wall_ms = None;
                        slot.unbench_count = checked_add(slot.unbench_count, 1)?;
                    }
                }
            }
            EnginePayload::WindowRoll(payload) => {
                self.counts.window_roll = checked_add(self.counts.window_roll, 1)?;
                let slot = self
                    .rolls
                    .entry(window_label(payload.window).to_owned())
                    .or_default();
                slot.count = checked_add(slot.count, 1)?;
                slot.last_reset_wall_ms = payload.reset_wall_ms;
            }
            EnginePayload::CooldownExpiry(payload) => {
                self.counts.cooldown_expiry = checked_add(self.counts.cooldown_expiry, 1)?;
                let slot = self
                    .cooldowns
                    .entry(payload.family.clone().unwrap_or_default())
                    .or_default();
                slot.expiry_count = checked_add(slot.expiry_count, 1)?;
                slot.last_expires_wall_ms = payload.expires_wall_ms;
            }
            EnginePayload::AccountLifecycle(payload) => {
                self.counts.account_lifecycle = checked_add(self.counts.account_lifecycle, 1)?;
                self.present = payload.change == AccountChange::Added;
                self.lifecycle_transitions = checked_add(self.lifecycle_transitions, 1)?;
            }
            EnginePayload::TeamPermit(payload) => {
                self.counts.team_permit = checked_add(self.counts.team_permit, 1)?;
                match payload.permit {
                    TeamPermitKind::Granted => {
                        self.permits.granted = checked_add(self.permits.granted, 1)?;
                        self.permits.active = checked_add(self.permits.active, 1)?;
                    }
                    TeamPermitKind::Renewed => {
                        self.permits.renewed = checked_add(self.permits.renewed, 1)?;
                    }
                    TeamPermitKind::Released | TeamPermitKind::Expired => {
                        if payload.permit == TeamPermitKind::Released {
                            self.permits.released = checked_add(self.permits.released, 1)?;
                        } else {
                            self.permits.expired = checked_add(self.permits.expired, 1)?;
                        }
                        if self.permits.active > 0 {
                            self.permits.active -= 1;
                        } else {
                            self.permits.unmatched_releases =
                                checked_add(self.permits.unmatched_releases, 1)?;
                        }
                    }
                }
            }
        }

        self.through_accepted_ordinal = accepted_ordinal;
        self.through_cursor = cursor;
        self.input_event_count = checked_add(self.input_event_count, 1)?;
        self.last_input_sha256 = chain_input(&self.last_input_sha256, &event.event_id);
        Ok(())
    }

    /// Reconstruct the legacy record shape from the window slots so the
    /// PRODUCTION predicates (`RateLimitInfo::is_exhausted_at`, the
    /// `window_is_exhausted` envelope) evaluate the engine's facts — one
    /// decision function, never a parallel reimplementation.
    pub fn as_rate_limit_info(&self) -> RateLimitInfo {
        RateLimitInfo {
            utilization_5h: self.window_5h.utilization(),
            reset_5h: self.window_5h.reset_wall_ms.map(|ms| ms / 1_000),
            status_5h: self
                .window_5h
                .status
                .and_then(window_status_str)
                .map(str::to_owned),
            utilization_7d: self.window_7d.utilization(),
            reset_7d: self.window_7d.reset_wall_ms.map(|ms| ms / 1_000),
            status_7d: self
                .window_7d
                .status
                .and_then(window_status_str)
                .map(str::to_owned),
            window_5h_updated_ms: self
                .window_5h
                .reported()
                .then_some(self.window_5h.observed_wall_ms),
            window_7d_updated_ms: self
                .window_7d
                .reported()
                .then_some(self.window_7d.observed_wall_ms),
            updated_ms: self
                .window_5h
                .observed_wall_ms
                .max(self.window_7d.observed_wall_ms),
            ..RateLimitInfo::default()
        }
    }

    /// The engine's routing-relevant projection at `now_secs` (clock is an
    /// input), mirroring `StateStore::routing_snapshot_with`'s window math
    /// exactly: lapsed resets are dropped, utilization zeroes with its lapsed
    /// reset, and exhaustion is the production `is_exhausted_at` predicate.
    pub fn routing_view(&self, now_secs: u64) -> EngineRoutingView {
        let info = self.as_rate_limit_info();
        let reset_5h = info.reset_5h.filter(|&reset| reset > now_secs);
        let reset_7d = info.reset_7d.filter(|&reset| reset > now_secs);
        EngineRoutingView {
            util_5h: if reset_5h.is_some() {
                info.utilization_5h.unwrap_or(0.0)
            } else {
                0.0
            },
            util_7d: if reset_7d.is_some() {
                info.utilization_7d.unwrap_or(0.0)
            } else {
                0.0
            },
            reset_5h_secs: reset_5h,
            reset_7d_secs: reset_7d,
            exhausted: info.is_exhausted_at(now_secs),
        }
    }
}

/// The clock-anchored routing projection of one account key's engine state.
#[derive(Clone, Debug, PartialEq)]
pub struct EngineRoutingView {
    pub util_5h: f64,
    pub util_7d: f64,
    pub reset_5h_secs: Option<u64>,
    pub reset_7d_secs: Option<u64>,
    pub exhausted: bool,
}

fn chain_input(previous_hex: &str, event_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(INPUT_CHAIN_DOMAIN);
    digest.update(previous_hex.as_bytes());
    digest.update([0]);
    digest.update(event_id.as_bytes());
    let bytes = digest.finalize();
    let mut out = String::with_capacity(64);
    use std::fmt::Write as _;
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_round_trips_the_predicate_vocabulary() {
        for (verbatim, normalized) in [
            (Some("allowed"), WindowStatus::Allowed),
            (Some("Rejected"), WindowStatus::Rejected),
            (Some("EXHAUSTED"), WindowStatus::Exhausted),
            (Some("warning"), WindowStatus::Unknown),
            (None, WindowStatus::Unknown),
        ] {
            assert_eq!(normalize_window_status(verbatim), normalized);
        }
        assert_eq!(window_status_str(WindowStatus::Unknown), None);
        assert_eq!(window_status_str(WindowStatus::Rejected), Some("rejected"));
    }

    #[test]
    fn omitted_slot_emits_no_event_and_reported_slot_replaces() {
        let mut info = RateLimitInfo {
            utilization_7d: Some(0.4),
            reset_7d: Some(2_000_000_000),
            status_7d: Some("allowed".into()),
            updated_ms: 5,
            ..RateLimitInfo::default()
        };
        let payloads = provider_window_payloads("claude", "a", &info);
        assert_eq!(payloads.len(), 1, "absent 5h slot must emit nothing");
        assert_eq!(payloads[0].window, WindowKind::SevenDay);

        info.utilization_5h = Some(0.0);
        let payloads = provider_window_payloads("claude", "a", &info);
        assert_eq!(
            payloads.len(),
            2,
            "a reported util-0.0 window still replaces"
        );
    }

    #[test]
    fn permit_release_never_underflows() {
        let mut state = KeyedReducerState::empty(TEAM_KEY_KIND, "team-a");
        let event = EngineEvent::new(
            super::super::events::EventSource {
                role: "actuator".into(),
                incarnation: "i".into(),
                binary_version: "t".into(),
            },
            1,
            super::super::events::EventTimes {
                event_wall_ms: Some(1),
                event_mono_ms: None,
                ingest_wall_ms: 1,
            },
            vec![team_key("team-a")],
            EnginePayload::TeamPermit(super::super::events::TeamPermitPayload {
                team: "team-a".into(),
                actor: "actor".into(),
                permit: TeamPermitKind::Released,
            }),
        )
        .unwrap();
        state.apply(1, 1, &event).unwrap();
        assert_eq!(state.permits.active, 0);
        assert_eq!(state.permits.unmatched_releases, 1);
    }
}
