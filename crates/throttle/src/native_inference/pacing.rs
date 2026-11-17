//! What the native route (`hv.inference/1`) does while an account paces
//! (VIBE-3285).
//!
//! The serve loop in `crate::proxy` is the donor's and is shared with the
//! classic edge. It calls into this module at four places and holds no
//! native-route behaviour of its own: the park budget of a native request,
//! the start rate of a lane, the time a pacing refusal names, and the
//! seconds that time is said in.
//!
//! The classic edge parks a request for the pool's queue wait (90 s by
//! default), because its clients treat a 429 as an error. A native caller is
//! the engine: it has a typed capacity refusal with a retry time, keeps the
//! turn and sends the call again at that time (where a cancel reaches it),
//! and gives up on a call that is silent for 30 s. So a native request is
//! never parked on an account's pacing: it is answered at once with the time
//! until there is room. The engine's own wait is not yet shown to a person
//! (VIBE-3295); nothing here makes it visible.

use std::collections::HashSet;

use crate::config::AccountConfig;
use crate::limiter::AdmissionLimiter;
use crate::provider::Provider;
use crate::state::StateStore;

/// The longest the native route may wait inside the serve loop before it
/// answers, in milliseconds: one `subscription_wait_ms` step. Every wait of
/// the loop that is not an account's pacing is cut to this bound for a
/// native request.
pub(crate) const HOLD_BOUND_MS: u64 = 250;

/// The start rate, in requests a minute, of the admission lane of an account
/// that is billed per call (the coordinator's ruling of 16 November 2026). A
/// composition may start its pool's lanes higher than the cold start; such
/// an account does not follow it, because a per-minute rate is the only
/// thing between a runaway turn and the account's balance until a call
/// carries a run budget.
pub(crate) const PER_CALL_START_RPM: u32 = 20;

/// The park budget of one request: the pool's own, cut to [`HOLD_BOUND_MS`]
/// for a native request.
pub(crate) fn park_budget(pool_budget_ms: u64, native: bool) -> u64 {
    if native {
        pool_budget_ms.min(HOLD_BOUND_MS)
    } else {
        pool_budget_ms
    }
}

/// The rate a lane of `provider` starts at when that is not the pool's own
/// start: [`PER_CALL_START_RPM`] for an account billed per call (the Claude
/// API-key provider) in a pool that starts higher.
pub(crate) fn lane_start_rpm(provider: &Provider, pool_initial_rpm: u32) -> Option<f64> {
    (matches!(provider, Provider::AnthropicApi) && pool_initial_rpm > PER_CALL_START_RPM)
        .then_some(f64::from(PER_CALL_START_RPM))
}

/// Reserve a slot and a rate token on `lane`, the admission lane of an
/// account of `provider`, starting a new lane at [`lane_start_rpm`] when
/// that applies.
pub(crate) fn try_acquire_lane(
    admission: &AdmissionLimiter,
    provider: &Provider,
    pool_initial_rpm: u32,
    lane: &str,
) -> bool {
    match lane_start_rpm(provider, pool_initial_rpm) {
        Some(start) => admission.try_acquire_from(lane, start),
        None => admission.try_acquire(lane),
    }
}

/// What one request asks of the accounts: which it has tried, which one is
/// the reserved API lane, the model family, the one account it may use when
/// it is bound to one, and the rolling-window rule in force.
pub(crate) struct Asked<'a> {
    pub(crate) tried: &'a HashSet<String>,
    pub(crate) api_lane: Option<&'a str>,
    pub(crate) family: &'a str,
    pub(crate) only: Option<&'a str>,
    pub(crate) burst_rpm_limit: u32,
}

/// How long until an account this request can use has room again by its own
/// pacing, in milliseconds: the soonest, over those accounts, of the later
/// of its next rate token and its rolling request window. Zero when neither
/// names a time (a concurrency slot is busy: it frees when a call in flight
/// ends).
///
/// An account the request can use is one the route itself counts as an
/// account (an Anthropic-native provider that holds a credential or a broker
/// lease: the built-in placeholder is neither) and that is available for
/// this model: its bucket is not cooling and its window is not used up (the
/// availability read covers both). An account outside that set names no time
/// of its own, and is not what the request waits on: counted, it would make
/// the answer "now".
pub(crate) fn wait_ms(
    accounts: &[AccountConfig],
    state: &StateStore,
    admission: &AdmissionLimiter,
    asked: &Asked<'_>,
) -> u64 {
    let family_of =
        |a: &AccountConfig| crate::proxy::admission_family_for_provider(&a.provider, asked.family);
    accounts
        .iter()
        .filter(|a| {
            asked.only.is_none_or(|name| a.name == name)
                && !asked.tried.contains(&a.name)
                && asked.api_lane != Some(a.name.as_str())
                && super::account_serves_native_route(
                    &a.provider,
                    a.credential.is_some(),
                    a.broker_lease.is_some(),
                )
                && state.is_available_for_model(&a.name, family_of(a))
        })
        .map(|a| {
            let lane = crate::proxy::admission_key(&a.name, family_of(a));
            let token = admission.next_token_in_ms(&lane).unwrap_or(0);
            let window = state
                .burst_room_in_ms(&a.name, asked.burst_rpm_limit)
                .unwrap_or(0);
            token.max(window)
        })
        .min()
        .unwrap_or(0)
}

/// The seconds a pacing refusal names for a wait of `wait_ms`: whole seconds,
/// rounded up, from 1 to 60. The refusal reaches the native route as a
/// `Retry-After` header.
pub(crate) fn retry_secs(wait_ms: u64) -> u64 {
    wait_ms.div_ceil(1_000).clamp(1, 60)
}
