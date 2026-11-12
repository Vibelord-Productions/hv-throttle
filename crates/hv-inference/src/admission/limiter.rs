//! Adaptive per-account admission and request pacing.
//!
//! Slow-start + AIMD hybrid with time-based recovery. Each account starts at
//! its learned last-known-good limit (restored from persisted state) or the
//! configured initial value, grows quickly while the account has never been
//! rate-limited (slow start), then settles into additive-increase /
//! multiplicative-decrease. Two properties are guaranteed by construction:
//!
//! - Failure state never accumulates: the recent-429 signal decays with a
//!   wall-clock half-life, and a decreased limit drifts back up with TIME,
//!   not only with successful traffic — an account that was halved and then
//!   starved of requests still recovers on its own.
//! - Learned capacity survives restarts: `learned()` exports per-account
//!   (limit, rpm) which the caller persists and feeds back through
//!   `restore()`, so a daemon restart never resets the pool to a cold start.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;

// AIMD constants are `pub(crate)` (visibility-ONLY, behavior-preserving) so the
// pure `control::control_law` fold IMPORTS them rather than re-declaring — the
// single source of truth, with the differential test as the backstop.
pub(crate) const MIN_LIMIT: f64 = 1.0;
/// Additive increase per success once out of slow start.
pub(crate) const AI_STEP: f64 = 0.5;
/// Multiplicative decrease on a burst 429. Gentler than halving: one unlucky
/// 429 should not destroy learned capacity.
pub(crate) const MD_FACTOR: f64 = 0.7;
/// Slow-start growth per success (until the first burst 429).
pub(crate) const SLOW_START_STEP: f64 = 1.0;
const RATE_ALPHA: f64 = 0.3;
const RECENT_429_HALF_LIFE_SECS: f64 = 60.0;
/// Time-based recovery: an idle or starved account regains this much
/// concurrency per minute toward its ceiling, so a decreased limit can never
/// get stuck (recovery does not require traffic).
pub(crate) const DRIFT_LIMIT_PER_MIN: f64 = 1.0;
pub(crate) const DRIFT_RPM_PER_MIN: f64 = 2.0;
/// RPM bucket burst depth: allows a small burst of requests to start together
/// (agent fan-out) instead of strictly one-per-interval pacing. The floor of
/// the learned-rate-scaled depth below.
const RPM_BURST_TOKENS: f64 = 3.0;

/// DEF-565 D5: burst depth scales with the lane's learned RPM so a warm
/// account absorbs an agent fan-out without pacing it into the parking queue,
/// clamped so a cold lane keeps the historical depth and a hot lane cannot
/// hoard unbounded tokens.
fn rpm_burst_cap(rpm: f64) -> f64 {
    (rpm / 10.0).clamp(RPM_BURST_TOKENS, 10.0)
}

#[derive(Debug, Clone)]
struct AccountLimit {
    limit: f64,
    in_flight: u32,
    recent_429: f64,
    recent_updated: Instant,
    rpm: f64,
    rpm_tokens: f64,
    rpm_updated: Instant,
    /// True until the account's first burst 429 — grow aggressively.
    slow_start: bool,
    /// Last time drift was applied.
    drift_updated: Instant,
    /// Provider-declared hard concurrency entitlement for this account/lane.
    /// `None` keeps the configured pool ceiling.
    declared_limit: Option<f64>,
}

impl AccountLimit {
    fn new(initial_limit: f64, initial_rpm: f64) -> Self {
        let now = Instant::now();
        Self {
            limit: initial_limit,
            in_flight: 0,
            recent_429: 0.0,
            recent_updated: now,
            rpm: initial_rpm,
            rpm_tokens: rpm_burst_cap(initial_rpm),
            rpm_updated: now,
            slow_start: true,
            drift_updated: now,
            declared_limit: None,
        }
    }

    fn effective_max_limit(&self, configured_max: f64) -> f64 {
        match self.declared_limit {
            // A provider-declared zero is a real hard stop, not an absent
            // declaration. The configured limiter itself always has a
            // positive floor; only explicit provider authority may close a
            // lane completely.
            Some(limit) => limit.min(configured_max).max(0.0),
            None => configured_max.max(MIN_LIMIT),
        }
    }

    fn admission_limit(&self, configured_max: f64) -> f64 {
        let effective_max = self.effective_max_limit(configured_max);
        if effective_max < MIN_LIMIT {
            0.0
        } else {
            self.limit.min(effective_max).floor().max(MIN_LIMIT)
        }
    }

    fn decay_recent(&mut self) {
        let elapsed = self.recent_updated.elapsed().as_secs_f64();
        if elapsed > 0.0 {
            self.recent_429 *= 2f64.powf(-elapsed / RECENT_429_HALF_LIFE_SECS);
            self.recent_updated = Instant::now();
        }
    }

    fn refill_rpm(&mut self) {
        let elapsed = self.rpm_updated.elapsed().as_secs_f64();
        self.rpm_updated = Instant::now();
        self.rpm_tokens =
            (self.rpm_tokens + elapsed * self.rpm / 60.0).min(rpm_burst_cap(self.rpm));
    }

    /// Time-based additive recovery toward the ceilings. This is what makes
    /// a post-429 decrease self-healing even with zero traffic.
    fn drift(&mut self, max_limit: f64, max_rpm: f64) {
        let minutes = self.drift_updated.elapsed().as_secs_f64() / 60.0;
        if minutes <= 0.0 {
            return;
        }
        self.drift_updated = Instant::now();
        self.limit = (self.limit + minutes * DRIFT_LIMIT_PER_MIN).min(max_limit);
        self.rpm = (self.rpm + minutes * DRIFT_RPM_PER_MIN).min(max_rpm);
    }
}

#[derive(Clone)]
pub struct AdmissionLimiter {
    inner: Arc<Mutex<HashMap<String, AccountLimit>>>,
    initial_limit: f64,
    max_limit: f64,
    initial_rpm: f64,
    max_rpm: f64,
}

/// Ephemeral concurrency-only AIMD for a separately bounded paid lane. No RPM
/// entitlement or persisted subscription capacity is borrowed by this owner.
#[derive(Clone)]
pub struct ConcurrencyLimiter {
    inner: Arc<Mutex<ConcurrencyState>>,
}

struct ConcurrencyState {
    limit: f64,
    /// Live ceiling; `set_ceiling` moves it with the paid lane's stream count.
    ceiling: f64,
    in_flight: u32,
    updated: Instant,
}

pub struct ConcurrencyPermit(ConcurrencyLimiter);

impl ConcurrencyLimiter {
    pub fn new(ceiling: u32) -> Self {
        let ceiling = f64::from(ceiling.max(1));
        Self {
            inner: Arc::new(Mutex::new(ConcurrencyState {
                limit: ceiling,
                ceiling,
                in_flight: 0,
                updated: Instant::now(),
            })),
        }
    }

    /// Move the ceiling at runtime. A raise is an operator decision and takes
    /// effect now (the learned limit jumps to the new ceiling; provider 429s
    /// pull it back as before); a cut lowers the learned limit to the ceiling.
    pub fn set_ceiling(&self, ceiling: u32) {
        let ceiling = f64::from(ceiling.max(1));
        let mut state = self.inner.lock();
        self.drift(&mut state);
        state.limit = if ceiling > state.ceiling {
            ceiling
        } else {
            state.limit.min(ceiling)
        };
        state.ceiling = ceiling;
    }

    fn drift(&self, state: &mut ConcurrencyState) {
        state.limit = (state.limit
            + state.updated.elapsed().as_secs_f64() / 60.0 * DRIFT_LIMIT_PER_MIN)
            .min(state.ceiling);
        state.updated = Instant::now();
    }

    pub fn try_acquire(&self) -> Option<ConcurrencyPermit> {
        let mut state = self.inner.lock();
        self.drift(&mut state);
        if f64::from(state.in_flight) >= state.limit.floor().max(MIN_LIMIT) {
            return None;
        }
        state.in_flight += 1;
        Some(ConcurrencyPermit(self.clone()))
    }

    pub fn on_burst_429(&self) {
        let mut state = self.inner.lock();
        self.drift(&mut state);
        state.limit = (state.limit * MD_FACTOR).max(MIN_LIMIT);
    }

    pub fn on_success(&self) {
        let mut state = self.inner.lock();
        self.drift(&mut state);
        state.limit = (state.limit + AI_STEP).min(state.ceiling);
    }

    pub fn snapshot(&self) -> (u32, f64) {
        let mut state = self.inner.lock();
        self.drift(&mut state);
        (state.in_flight, state.limit.floor().max(MIN_LIMIT))
    }
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        self.0.inner.lock().in_flight -= 1;
    }
}

/// Read-only admission view of one account lane, produced by
/// [`AdmissionLimiter::admission_probe`]. Carries everything routing needs to
/// partition candidates by concurrency readiness (DEF-566) without another
/// limiter lock.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdmissionProbe {
    pub in_flight: u32,
    pub admission_limit: f64,
    pub rpm_tokens: f64,
    pub recent_429: f64,
}

impl AdmissionProbe {
    /// Whole concurrency slots still open on this lane, floored at zero.
    pub fn concurrency_headroom(&self) -> f64 {
        (self.admission_limit - f64::from(self.in_flight)).max(0.0)
    }
}

impl Default for AdmissionLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl AdmissionLimiter {
    pub fn new() -> Self {
        // Matches `TrafficControlConfig::default()`'s cold floor (DEF-565 D5).
        Self::with_limits(4, 16, 20, 60)
    }

    pub fn with_limits(
        initial_concurrency: u32,
        max_concurrency: u32,
        initial_rpm: u32,
        max_rpm: u32,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            initial_limit: initial_concurrency.max(1) as f64,
            max_limit: max_concurrency.max(initial_concurrency).max(1) as f64,
            initial_rpm: initial_rpm.max(1) as f64,
            max_rpm: max_rpm.max(initial_rpm).max(1) as f64,
        }
    }

    fn entry<'a>(
        &self,
        map: &'a mut HashMap<String, AccountLimit>,
        account: &str,
    ) -> &'a mut AccountLimit {
        let initial_limit = self.initial_limit;
        let initial_rpm = self.initial_rpm;
        map.entry(account.to_owned())
            .or_insert_with(|| AccountLimit::new(initial_limit, initial_rpm))
    }

    /// Reserve both a concurrency slot and one RPM token.
    pub fn try_acquire(&self, account: &str) -> bool {
        let (max_limit, max_rpm) = (self.max_limit, self.max_rpm);
        let mut map = self.inner.lock();
        let entry = self.entry(&mut map, account);
        let effective_max = entry.effective_max_limit(max_limit);
        entry.drift(effective_max, max_rpm);
        entry.refill_rpm();
        if (entry.in_flight as f64) < entry.admission_limit(max_limit) && entry.rpm_tokens >= 1.0 {
            entry.in_flight += 1;
            entry.rpm_tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn release(&self, account: &str) {
        if let Some(entry) = self.inner.lock().get_mut(account) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
        }
    }

    pub fn on_success(&self, account: &str) {
        let mut map = self.inner.lock();
        let max_limit = self.max_limit;
        let max_rpm = self.max_rpm;
        let entry = self.entry(&mut map, account);
        entry.decay_recent();
        let step = if entry.slow_start {
            SLOW_START_STEP
        } else {
            AI_STEP
        };
        entry.limit = (entry.limit + step).min(entry.effective_max_limit(max_limit));
        entry.rpm = (entry.rpm + 1.0).min(max_rpm);
        entry.recent_429 *= 1.0 - RATE_ALPHA;
    }

    pub fn on_burst_429(&self, account: &str) {
        let configured_max = self.max_limit;
        let mut map = self.inner.lock();
        let entry = self.entry(&mut map, account);
        entry.decay_recent();
        entry.slow_start = false;
        let effective_max = entry.effective_max_limit(configured_max);
        entry.limit = if effective_max < MIN_LIMIT {
            0.0
        } else {
            (entry.limit * MD_FACTOR).max(MIN_LIMIT).min(effective_max)
        };
        entry.rpm = (entry.rpm * MD_FACTOR).max(1.0);
        entry.rpm_tokens = entry.rpm_tokens.min(1.0);
        entry.drift_updated = Instant::now();
        entry.recent_429 = entry.recent_429 * (1.0 - RATE_ALPHA) + RATE_ALPHA;
    }

    pub fn recent_429(&self, account: &str) -> f64 {
        let mut map = self.inner.lock();
        let Some(entry) = map.get_mut(account) else {
            return 0.0;
        };
        entry.decay_recent();
        entry.recent_429
    }

    pub fn has_free_slot(&self, account: &str) -> bool {
        let (max_limit, max_rpm) = (self.max_limit, self.max_rpm);
        let mut map = self.inner.lock();
        let entry = self.entry(&mut map, account);
        let effective_max = entry.effective_max_limit(max_limit);
        entry.drift(effective_max, max_rpm);
        entry.refill_rpm();
        (entry.in_flight as f64) < entry.admission_limit(max_limit) && entry.rpm_tokens >= 1.0
    }

    /// Read-only per-account admission view for routing decisions (DEF-566).
    ///
    /// Unlike `has_free_slot`/`snapshot`, this writes nothing: drift, RPM
    /// refill, and 429 decay are computed arithmetically from the stored
    /// timestamps, so a routing pass can probe every account without mutating
    /// any lane. A never-seen account reports its cold-start capacity — fresh
    /// accounts have headroom by construction, mirroring `is_candidate`'s
    /// "no state data = available".
    pub fn admission_probe(&self, account: &str) -> AdmissionProbe {
        let (max_limit, max_rpm) = (self.max_limit, self.max_rpm);
        let map = self.inner.lock();
        let Some(entry) = map.get(account) else {
            return AdmissionProbe {
                in_flight: 0,
                admission_limit: self.initial_limit.min(max_limit).floor().max(MIN_LIMIT),
                rpm_tokens: rpm_burst_cap(self.initial_rpm),
                recent_429: 0.0,
            };
        };
        let effective_max = entry.effective_max_limit(max_limit);
        let drift_minutes = entry.drift_updated.elapsed().as_secs_f64() / 60.0;
        let limit = (entry.limit + drift_minutes * DRIFT_LIMIT_PER_MIN).min(effective_max);
        let rpm = (entry.rpm + drift_minutes * DRIFT_RPM_PER_MIN).min(max_rpm);
        let admission_limit = if effective_max < MIN_LIMIT {
            0.0
        } else {
            limit.min(effective_max).floor().max(MIN_LIMIT)
        };
        let rpm_elapsed = entry.rpm_updated.elapsed().as_secs_f64();
        let rpm_tokens = (entry.rpm_tokens + rpm_elapsed * rpm / 60.0).min(rpm_burst_cap(rpm));
        let recent_elapsed = entry.recent_updated.elapsed().as_secs_f64();
        let recent_429 = entry.recent_429 * 2f64.powf(-recent_elapsed / RECENT_429_HALF_LIFE_SECS);
        AdmissionProbe {
            in_flight: entry.in_flight,
            admission_limit,
            rpm_tokens,
            recent_429,
        }
    }

    /// Export learned per-account capacity `(limit, rpm)` for persistence.
    /// Only capacity is exported — never failure signals (recent_429,
    /// in_flight), so a restart can never resurrect failure state.
    pub fn learned(&self) -> HashMap<String, (f64, f64)> {
        let map = self.inner.lock();
        map.iter()
            .map(|(key, value)| (key.clone(), (value.limit, value.rpm)))
            .collect()
    }

    /// Install a provider-declared hard concurrency entitlement. This is not a
    /// learned AIMD value: growth and idle recovery may approach it but can never
    /// exceed it. A newly discovered entitlement seeds a cold lane at the
    /// provider-declared capacity instead of making paid capacity rediscover
    /// itself through successes. Restored learned lanes keep their learned
    /// value, and subsequent declarations never erase a real AIMD decrease. A
    /// newly lowered ceiling immediately clamps future admission;
    /// already-running requests are allowed to drain normally. Zero is a
    /// provider-declared hard stop. If the provider later raises a ceiling and
    /// the lane was sitting exactly at the old declaration, the known new
    /// entitlement is installed immediately; a real AIMD decrease below the
    /// old ceiling remains preserved.
    pub fn set_concurrency_ceiling(&self, account: &str, ceiling: u32) {
        let mut map = self.inner.lock();
        let configured_max = self.max_limit;
        let entry = self.entry(&mut map, account);
        let prior_effective_max = entry.effective_max_limit(configured_max);
        let was_at_prior_ceiling = entry.limit >= prior_effective_max;
        let ceiling = f64::from(ceiling);
        let first_declaration = entry.declared_limit.is_none();
        entry.declared_limit = Some(ceiling);
        let effective_max = entry.effective_max_limit(configured_max);
        if (first_declaration && entry.slow_start)
            || (effective_max > prior_effective_max && was_at_prior_ceiling)
        {
            entry.limit = effective_max;
            entry.slow_start = false;
        } else {
            entry.limit = entry.limit.min(effective_max);
        }
    }

    /// Remove a provider declaration when its authority disappears (for
    /// example, an OAuth-only usage feed is replaced by a static credential).
    /// The learned limit is retained, bounded by the configured ceiling, while
    /// a prior explicit zero returns to the normal one-slot floor. Subsequent
    /// AIMD success/drift may again approach the configured ceiling.
    pub fn clear_concurrency_ceiling(&self, account: &str) {
        let mut map = self.inner.lock();
        let Some(entry) = map.get_mut(account) else {
            return;
        };
        entry.declared_limit = None;
        entry.limit = entry.limit.clamp(MIN_LIMIT, self.max_limit);
    }

    /// Seed accounts with previously learned capacity. Values are clamped to
    /// the configured ceilings and floors; restored accounts skip slow start
    /// (their capacity is already known).
    pub fn restore(&self, learned: &HashMap<String, (f64, f64)>) {
        let mut map = self.inner.lock();
        for (account, (limit, rpm)) in learned {
            let entry = map
                .entry(account.clone())
                .or_insert_with(|| AccountLimit::new(self.initial_limit, self.initial_rpm));
            let effective_max = entry.effective_max_limit(self.max_limit);
            entry.limit = limit.clamp(self.initial_limit.min(effective_max), effective_max);
            entry.rpm = rpm.clamp(1.0, self.max_rpm);
            entry.slow_start = false;
        }
    }

    /// Snapshot of (in_flight, concurrency limit, recent 429, adaptive RPM).
    pub fn snapshot(&self) -> HashMap<String, (u32, f64, f64, f64)> {
        let (max_limit, max_rpm) = (self.max_limit, self.max_rpm);
        let mut map = self.inner.lock();
        for entry in map.values_mut() {
            let effective_max = entry.effective_max_limit(max_limit);
            entry.drift(effective_max, max_rpm);
            entry.decay_recent();
            entry.refill_rpm();
        }
        map.iter()
            .map(|(key, value)| {
                (
                    key.clone(),
                    (value.in_flight, value.limit, value.recent_429, value.rpm),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn paid_concurrency_recovers_by_time_without_rpm_or_traffic() {
        let limiter = super::ConcurrencyLimiter::new(16);
        for _ in 0..12 {
            limiter.on_burst_429();
        }
        assert_eq!(limiter.snapshot().1, 1.0);
        let permit = limiter.try_acquire().unwrap();
        assert!(limiter.try_acquire().is_none());
        drop(permit);
        limiter.inner.lock().updated =
            std::time::Instant::now() - std::time::Duration::from_secs(900);
        assert_eq!(limiter.snapshot().1, 16.0);
        let running: Vec<_> = (0..16).map(|_| limiter.try_acquire().unwrap()).collect();
        assert!(limiter.try_acquire().is_none());
        drop(running);
        assert_eq!(limiter.snapshot().0, 0);
    }

    use super::*;
    use std::time::Duration;

    fn fixed_admission(concurrency: u32) -> AdmissionLimiter {
        let limiter = AdmissionLimiter::with_limits(concurrency, concurrency, 10, 10);
        {
            let mut map = limiter.inner.lock();
            let entry = limiter.entry(&mut map, "lane");
            // Keep the initial burst tokens, but disable refill and drift in
            // these fixtures so wall time cannot affect the assertions.
            entry.rpm = 0.0;
            entry.drift_updated = Instant::now() + Duration::from_secs(3_600);
        }
        limiter
    }

    fn assert_admission_limit(limiter: &AdmissionLimiter) {
        let probe = limiter.admission_probe("lane");
        assert_eq!(probe.admission_limit, 2.0);
        assert!(probe.in_flight <= 2, "admission concurrency limit exceeded");
    }

    #[test]
    fn admission_concurrency_limit_is_per_account() {
        let limiter = fixed_admission(2);
        assert!(limiter.try_acquire("lane"));
        assert!(limiter.try_acquire("lane"));
        assert!(!limiter.try_acquire("lane"));
        assert_admission_limit(&limiter);
        assert_eq!(limiter.admission_probe("lane").in_flight, 2);
        assert!(limiter.try_acquire("other"));
        assert_eq!(limiter.admission_probe("lane").in_flight, 2);
    }

    #[test]
    #[should_panic(expected = "admission concurrency limit exceeded")]
    fn sabotage_an_extra_admission_turns_the_concurrency_limit_assert_red() {
        let limiter = fixed_admission(2);
        assert!(limiter.try_acquire("lane"));
        assert!(limiter.try_acquire("lane"));
        limiter
            .inner
            .lock()
            .get_mut("lane")
            .expect("seeded lane")
            .in_flight += 1;
        assert_admission_limit(&limiter);
    }

    fn exhausted_rate_limiter() -> AdmissionLimiter {
        let limiter = fixed_admission(4);
        // A 10 RPM account has three burst tokens, independent of its slots.
        for _ in 0..3 {
            assert!(limiter.try_acquire("lane"));
            limiter.release("lane");
        }
        limiter
    }

    fn assert_rate_limit(limiter: &AdmissionLimiter) {
        assert!(!limiter.try_acquire("lane"), "RPM limit exceeded");
        let probe = limiter.admission_probe("lane");
        assert_eq!(probe.in_flight, 0);
        assert_eq!(probe.concurrency_headroom(), 4.0);
        assert_eq!(probe.rpm_tokens, 0.0);
        assert!(!limiter.has_free_slot("lane"));
    }

    #[test]
    fn admission_rpm_limit_refuses_with_concurrency_headroom() {
        assert_rate_limit(&exhausted_rate_limiter());
    }

    #[test]
    #[should_panic(expected = "RPM limit exceeded")]
    fn sabotage_refunding_a_token_turns_the_rpm_limit_assert_red() {
        let limiter = exhausted_rate_limiter();
        limiter
            .inner
            .lock()
            .get_mut("lane")
            .expect("seeded lane")
            .rpm_tokens += 1.0;
        assert_rate_limit(&limiter);
    }

    fn assert_admission_refusal(admitted: bool, before: AdmissionProbe, after: AdmissionProbe) {
        assert!(!admitted, "admission refusal must be false");
        assert_eq!(after, before, "a refusal must not reserve capacity");
    }

    #[test]
    fn admission_refusal_is_false_without_a_slot_or_token_debit() {
        let full = fixed_admission(1);
        assert!(full.try_acquire("lane"));
        for limiter in [full, exhausted_rate_limiter()] {
            let before = limiter.admission_probe("lane");
            let admitted = limiter.try_acquire("lane");
            assert_admission_refusal(admitted, before, limiter.admission_probe("lane"));
        }
    }

    #[test]
    #[should_panic(expected = "admission refusal must be false")]
    fn sabotage_inverting_the_admission_refusal_turns_its_assert_red() {
        let limiter = exhausted_rate_limiter();
        let before = limiter.admission_probe("lane");
        let admitted = limiter.try_acquire("lane");
        assert_admission_refusal(!admitted, before, limiter.admission_probe("lane"));
    }

    fn assert_admission_release(limiter: &AdmissionLimiter) {
        let probe = limiter.admission_probe("lane");
        assert_eq!(probe.in_flight, 0, "admission release leaked a slot");
        assert_eq!(probe.rpm_tokens, 1.0, "release must not refund RPM tokens");
        assert!(limiter.try_acquire("lane"), "released slot must admit");
        limiter.release("lane");
        assert_eq!(limiter.admission_probe("lane").in_flight, 0);
        assert!(
            !limiter.try_acquire("lane"),
            "release must not bypass pacing"
        );
    }

    #[test]
    fn admission_release_restores_slots_without_refunding_tokens_or_underflow() {
        let limiter = fixed_admission(2);
        assert!(limiter.try_acquire("lane"));
        assert!(limiter.try_acquire("lane"));
        assert!(limiter.try_acquire("other"));
        limiter.release("lane");
        assert_eq!(limiter.admission_probe("lane").in_flight, 1);
        limiter.release("lane");
        limiter.release("lane");
        limiter.release("unknown");
        assert!(!limiter.learned().contains_key("unknown"));
        assert_eq!(limiter.admission_probe("other").in_flight, 1);
        assert_admission_release(&limiter);
    }

    #[test]
    #[should_panic(expected = "admission release leaked a slot")]
    fn sabotage_omitting_an_admission_release_turns_its_assert_red() {
        let limiter = fixed_admission(2);
        assert!(limiter.try_acquire("lane"));
        assert!(limiter.try_acquire("lane"));
        limiter.release("lane");
        assert_admission_release(&limiter);
    }

    fn assert_paid_limit(limiter: &ConcurrencyLimiter) {
        let (in_flight, limit) = limiter.snapshot();
        assert_eq!(limit, 2.0);
        assert!(in_flight <= 2, "paid concurrency limit exceeded");
    }

    #[test]
    fn paid_concurrency_limit_is_shared_by_clones() {
        let limiter = ConcurrencyLimiter::new(2);
        let clone = limiter.clone();
        let _first = limiter.try_acquire().expect("first slot");
        let _second = clone.try_acquire().expect("second slot");
        assert!(limiter.try_acquire().is_none());
        assert!(clone.try_acquire().is_none());
        assert_paid_limit(&limiter);
        assert_eq!(limiter.snapshot().0, 2);
    }

    #[test]
    #[should_panic(expected = "paid concurrency limit exceeded")]
    fn sabotage_an_extra_paid_permit_turns_the_limit_assert_red() {
        let limiter = ConcurrencyLimiter::new(2);
        let _first = limiter.try_acquire().expect("first slot");
        let _second = limiter.try_acquire().expect("second slot");
        limiter.inner.lock().in_flight += 1;
        assert_paid_limit(&limiter);
    }

    fn assert_paid_refusal(permit: Option<ConcurrencyPermit>, before: u32, after: u32) {
        assert!(permit.is_none(), "paid concurrency refusal must be None");
        assert_eq!(after, before, "a refusal must not reserve a slot");
    }

    #[test]
    fn paid_concurrency_refusal_is_none_without_a_slot_debit() {
        let limiter = ConcurrencyLimiter::new(1);
        let _permit = limiter.try_acquire().expect("only slot");
        let before = limiter.snapshot().0;
        let refused = limiter.try_acquire();
        assert_paid_refusal(refused, before, limiter.snapshot().0);
    }

    #[test]
    #[should_panic(expected = "paid concurrency refusal must be None")]
    fn sabotage_returning_a_paid_permit_on_refusal_turns_its_assert_red() {
        let limiter = ConcurrencyLimiter::new(1);
        let permit = limiter.try_acquire();
        let before = limiter.snapshot().0;
        assert!(limiter.try_acquire().is_none());
        assert_paid_refusal(permit, before, limiter.snapshot().0);
    }

    fn assert_paid_release(limiter: &ConcurrencyLimiter) {
        assert_eq!(limiter.snapshot().0, 0, "paid release leaked a slot");
        let first = limiter.try_acquire().expect("released first slot");
        let second = limiter.try_acquire().expect("released second slot");
        assert!(limiter.try_acquire().is_none());
        drop((first, second));
        assert_eq!(limiter.snapshot(), (0, 2.0));
    }

    #[test]
    fn paid_concurrency_release_restores_capacity_through_a_clone() {
        let limiter = ConcurrencyLimiter::new(2);
        let first = limiter.try_acquire().expect("first slot");
        let second = limiter.clone().try_acquire().expect("second slot");
        drop(first);
        assert_eq!(limiter.snapshot().0, 1);
        drop(second);
        assert_paid_release(&limiter);
    }

    #[test]
    #[should_panic(expected = "paid release leaked a slot")]
    fn sabotage_retaining_a_paid_permit_turns_the_release_assert_red() {
        let limiter = ConcurrencyLimiter::new(2);
        let _retained = limiter.try_acquire().expect("first slot");
        assert_paid_release(&limiter);
    }

    #[test]
    fn cold_start_allows_initial_concurrency_and_burst() {
        let limiter = AdmissionLimiter::with_limits(2, 16, 10, 60);
        assert!(limiter.try_acquire("a"));
        assert!(limiter.try_acquire("a"), "initial concurrency is 2");
        assert!(!limiter.try_acquire("a"), "third exceeds the initial limit");
    }

    #[test]
    fn admission_probe_matches_snapshot_without_mutating() {
        let limiter = AdmissionLimiter::with_limits(2, 16, 60, 60);
        assert!(limiter.try_acquire("a"));
        limiter.on_success("a");
        limiter.on_burst_429("a");
        let learned_before = limiter.learned();
        let probe = limiter.admission_probe("a");
        // The probe writes nothing: learned capacity and a second probe agree.
        assert_eq!(limiter.learned(), learned_before, "probe must not mutate");
        let snap = limiter.snapshot()["a"];
        assert_eq!(probe.in_flight, snap.0);
        // snapshot() applies drift/decay/refill in place; the arithmetic probe
        // computed the same view moments earlier — tolerance absorbs the
        // sub-millisecond clock advance between the two reads.
        assert!(
            (probe.admission_limit - snap.1.floor().max(MIN_LIMIT)).abs() < 1e-2,
            "probe limit {} vs snapshot {}",
            probe.admission_limit,
            snap.1
        );
        assert!((probe.recent_429 - snap.2).abs() < 1e-2);
        assert!(probe.rpm_tokens <= RPM_BURST_TOKENS);
    }

    #[test]
    fn admission_probe_fresh_account_has_cold_start_headroom() {
        let limiter = AdmissionLimiter::with_limits(2, 16, 10, 60);
        let probe = limiter.admission_probe("never-seen");
        assert_eq!(probe.in_flight, 0);
        assert!(
            (probe.admission_limit - 2.0).abs() < f64::EPSILON,
            "fresh lane reports the cold-start limit"
        );
        assert!(probe.concurrency_headroom() >= 2.0);
        assert!(probe.rpm_tokens >= 1.0, "fresh lane holds burst tokens");
        assert_eq!(
            limiter.learned().len(),
            0,
            "probing must not materialize a lane"
        );
    }

    #[test]
    fn admission_probe_sees_saturation_and_release() {
        let limiter = AdmissionLimiter::with_limits(2, 16, 60, 60);
        assert!(limiter.try_acquire("a"));
        assert!(limiter.try_acquire("a"));
        let saturated = limiter.admission_probe("a");
        assert_eq!(saturated.in_flight, 2);
        assert!(
            saturated.concurrency_headroom() < 1.0,
            "both cold-start slots held"
        );
        limiter.release("a");
        let open = limiter.admission_probe("a");
        assert!(
            open.concurrency_headroom() >= 1.0,
            "released slot is visible"
        );
    }

    #[test]
    fn slow_start_grows_fast_until_first_429() {
        let limiter = AdmissionLimiter::with_limits(2, 16, 60, 60);
        for _ in 0..5 {
            limiter.on_success("a");
        }
        let snapshot = limiter.snapshot();
        assert!(snapshot["a"].1 >= 7.0, "slow start: +1 per success");
        limiter.on_burst_429("a");
        let after = limiter.snapshot()["a"].1;
        limiter.on_success("a");
        let grown = limiter.snapshot()["a"].1;
        // Tolerance absorbs the sub-millisecond time-drift applied by snapshot().
        assert!(
            (grown - after - AI_STEP).abs() < 1e-3,
            "post-429 growth is additive: {after} -> {grown}"
        );
    }

    #[test]
    fn burst_429_decrease_recovers_by_time_without_traffic() {
        let limiter = AdmissionLimiter::with_limits(2, 16, 10, 60);
        for _ in 0..10 {
            limiter.on_success("a");
        }
        limiter.on_burst_429("a");
        let decreased = limiter.snapshot()["a"].1;
        // Simulate idle time: rewind the drift clock by 5 minutes.
        {
            let mut map = limiter.inner.lock();
            let entry = map.get_mut("a").unwrap();
            entry.drift_updated = Instant::now() - Duration::from_secs(300);
        }
        let recovered = limiter.snapshot()["a"].1;
        assert!(
            recovered > decreased + 4.0,
            "idle drift must restore capacity: {decreased} -> {recovered}"
        );
    }

    #[test]
    fn success_never_exceeds_configured_max() {
        let limiter = AdmissionLimiter::with_limits(1, 4, 120, 120);
        for _ in 0..100 {
            limiter.on_success("a");
        }
        assert_eq!(limiter.snapshot()["a"].1, 4.0);
    }

    #[test]
    fn provider_declared_concurrency_ceiling_binds_growth_and_admission() {
        let limiter = AdmissionLimiter::with_limits(2, 16, 120, 120);
        limiter.set_concurrency_ceiling("kimi|other", 3);
        assert_eq!(
            limiter.snapshot()["kimi|other"].1,
            3.0,
            "the first provider declaration must seed a cold lane at entitlement"
        );
        limiter.on_burst_429("kimi|other");
        let decreased = limiter.inner.lock()["kimi|other"].limit;
        assert!(decreased < 3.0);
        limiter.set_concurrency_ceiling("kimi|other", 3);
        assert_eq!(
            limiter.inner.lock()["kimi|other"].limit,
            decreased,
            "a repeated poll must not erase a real AIMD decrease"
        );
        for _ in 0..20 {
            limiter.on_success("kimi|other");
        }
        assert_eq!(limiter.snapshot()["kimi|other"].1, 3.0);

        let admission = AdmissionLimiter::with_limits(2, 16, 120, 120);
        admission.set_concurrency_ceiling("kimi|other", 3);
        assert!(admission.try_acquire("kimi|other"));
        assert!(admission.try_acquire("kimi|other"));
        assert!(admission.try_acquire("kimi|other"));
        assert!(!admission.try_acquire("kimi|other"));

        admission.set_concurrency_ceiling("kimi|other", 0);
        assert_eq!(admission.snapshot()["kimi|other"].1, 0.0);
        assert!(
            !admission.try_acquire("kimi|other"),
            "an explicit provider zero must close the lane completely"
        );
        admission.on_burst_429("kimi|other");
        assert_eq!(
            admission.snapshot()["kimi|other"].1,
            0.0,
            "AIMD must not reopen a provider-closed lane"
        );
        admission.set_concurrency_ceiling("kimi|other", 4);
        assert_eq!(
            admission.snapshot()["kimi|other"].1,
            4.0,
            "a raised provider entitlement must recover a lane that was exactly at zero"
        );

        admission.clear_concurrency_ceiling("kimi|other");
        for _ in 0..20 {
            admission.on_success("kimi|other");
        }
        assert!(
            admission.snapshot()["kimi|other"].1 > 4.0,
            "removing provider authority must let the lane grow toward its configured ceiling"
        );

        let closed = AdmissionLimiter::with_limits(2, 16, 120, 120);
        closed.set_concurrency_ceiling("kimi|other", 0);
        assert!(!closed.try_acquire("kimi|other"));
        closed.clear_concurrency_ceiling("kimi|other");
        assert!(
            closed.try_acquire("kimi|other"),
            "a retired explicit zero must not strand the successor credential"
        );
    }

    #[test]
    fn learned_capacity_round_trips_without_failure_state() {
        let limiter = AdmissionLimiter::with_limits(2, 16, 10, 60);
        for _ in 0..8 {
            limiter.on_success("a");
        }
        limiter.on_burst_429("a");
        let learned = limiter.learned();
        assert!(learned["a"].0 > 2.0);

        let fresh = AdmissionLimiter::with_limits(2, 16, 10, 60);
        fresh.restore(&learned);
        let snapshot = fresh.snapshot();
        // Tolerance absorbs the sub-millisecond time-drift applied by snapshot().
        assert!(
            (snapshot["a"].1 - learned["a"].0).abs() < 1e-3,
            "restored limit matches learned capacity"
        );
        assert_eq!(snapshot["a"].2, 0.0, "recent_429 must NOT be restored");
    }

    #[test]
    fn restore_clamps_to_ceilings() {
        let fresh = AdmissionLimiter::with_limits(2, 8, 10, 30);
        let mut learned = HashMap::new();
        learned.insert("a".to_owned(), (100.0, 500.0));
        fresh.restore(&learned);
        let snapshot = fresh.snapshot();
        assert_eq!(snapshot["a"].1, 8.0);
        assert!(snapshot["a"].3 <= 30.0);
    }

    /// 0.3.1-C fleet case: a high-concurrency acquire/release storm must
    /// conserve permits exactly. A single leaked slot is permanent
    /// ineligibility on that lane (in_flight never returns to zero, headroom
    /// never recovers), which routing then reads as saturation forever.
    #[test]
    fn concurrent_acquire_release_storm_conserves_permits() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        // initial == max so drift cannot move the concurrency limit; RPM is
        // huge so pacing refills within the storm and never wedges the lane.
        let limiter = AdmissionLimiter::with_limits(4, 4, 600_000, 600_000);
        let successes = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let limiter = limiter.clone();
            let successes = Arc::clone(&successes);
            handles.push(std::thread::spawn(move || {
                for _ in 0..200 {
                    if limiter.try_acquire("lane") {
                        successes.fetch_add(1, Ordering::Relaxed);
                        std::thread::yield_now();
                        limiter.release("lane");
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().expect("storm thread panicked");
        }

        assert!(
            successes.load(Ordering::Relaxed) > 0,
            "the storm must actually admit work for conservation to mean anything"
        );
        let probe = limiter.admission_probe("lane");
        assert_eq!(
            probe.in_flight, 0,
            "every acquired permit must be released: a leaked slot is permanent ineligibility"
        );
        assert!(
            (probe.concurrency_headroom() - 4.0).abs() < f64::EPSILON,
            "headroom must return to the full limit after the drain, got {}",
            probe.concurrency_headroom()
        );
    }

    /// 0.3.1-C fleet case: a lane saturated to its concurrency limit must
    /// become eligible again the moment its in-flight work drains — admission
    /// recovery must not depend on time, traffic, or a 429 ever arriving.
    #[test]
    fn saturated_lane_becomes_eligible_again_after_drain() {
        let limiter = AdmissionLimiter::with_limits(2, 2, 60, 60);
        assert!(limiter.try_acquire("lane"));
        assert!(limiter.try_acquire("lane"));
        assert!(
            !limiter.has_free_slot("lane"),
            "both slots held: the lane must report saturation"
        );
        assert!(!limiter.try_acquire("lane"), "saturated lane must refuse");

        limiter.release("lane");
        assert!(
            limiter.has_free_slot("lane"),
            "one release must make the lane eligible again immediately"
        );
        limiter.release("lane");
        let probe = limiter.admission_probe("lane");
        assert_eq!(probe.in_flight, 0);
        assert!(
            limiter.try_acquire("lane"),
            "drained lane must admit again without waiting for drift or traffic"
        );
    }

    #[test]
    fn recent_429_decays_with_wall_clock() {
        let limiter = AdmissionLimiter::new();
        limiter.on_burst_429("a");
        assert!(limiter.recent_429("a") > 0.0);
        {
            let mut map = limiter.inner.lock();
            let entry = map.get_mut("a").unwrap();
            entry.recent_updated = Instant::now() - Duration::from_secs(600);
        }
        assert!(limiter.recent_429("a") < 0.01, "10 half-lives ≈ zero");
    }
}
