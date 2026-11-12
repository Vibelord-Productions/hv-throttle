//! The adaptive concurrency and request-rate row for one account lane.
//!
//! The row owns only routing state. It never stores credentials, prompts, or
//! response bodies. [`crate::admission::limiter::AdmissionLimiter`] stores one
//! row per account, while the owner can reuse the same arithmetic without
//! adding I/O, async work, or a second state authority.

use std::time::Instant;

/// The lowest open concurrency limit allowed by learned AIMD state.
pub(crate) const MIN_LIMIT: f64 = 1.0;
/// Additive increase per success after slow start.
pub(crate) const AI_STEP: f64 = 0.5;
/// Multiplicative decrease after a burst rate-limit response.
pub(crate) const MD_FACTOR: f64 = 0.7;
/// Slow-start increase per success before the first burst rate-limit response.
pub(crate) const SLOW_START_STEP: f64 = 1.0;
pub(crate) const RATE_ALPHA: f64 = 0.3;
pub(crate) const RECENT_429_HALF_LIFE_SECS: f64 = 60.0;
/// Idle recovery toward the configured concurrency ceiling, per minute.
pub(crate) const DRIFT_LIMIT_PER_MIN: f64 = 1.0;
/// Idle recovery toward the configured RPM ceiling, per minute.
pub(crate) const DRIFT_RPM_PER_MIN: f64 = 2.0;
pub(crate) const RPM_BURST_TOKENS: f64 = 3.0;

/// Calculate the burst-token ceiling for a learned requests-per-minute rate.
pub(crate) fn rpm_burst_cap(rpm: f64) -> f64 {
    (rpm / 10.0).clamp(RPM_BURST_TOKENS, 10.0)
}

/// A single account lane's adaptive concurrency and RPM state.
///
/// The row contains no identity or payload data. Its timestamps are monotonic
/// process-local observations used only to preserve the limiter's recovery and
/// refill behavior. Callers provide configured ceilings for every calculation.
#[derive(Debug, Clone)]
pub struct LaneRow {
    pub(crate) limit: f64,
    pub(crate) in_flight: u32,
    recent_429: f64,
    pub(crate) recent_updated: Instant,
    pub(crate) rpm: f64,
    pub(crate) rpm_tokens: f64,
    rpm_updated: Instant,
    /// True until the lane receives its first burst rate-limit response.
    slow_start: bool,
    /// Last monotonic observation used for idle recovery.
    pub(crate) drift_updated: Instant,
    /// Provider-declared hard concurrency entitlement for this lane.
    declared_limit: Option<f64>,
}

/// A read of the row after applying elapsed-time recovery and refill.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LaneSnapshot {
    /// Number of requests currently using the lane.
    pub in_flight: u32,
    /// Learned concurrency limit before flooring for admission.
    pub limit: f64,
    /// Requests-per-minute burst tokens available to acquire.
    pub rpm_tokens: f64,
    /// Decayed burst-rate-limit signal.
    pub recent_429: f64,
    /// Learned requests-per-minute rate.
    pub rpm: f64,
}

impl LaneRow {
    /// Create a cold lane at the configured initial concurrency and RPM.
    /// HV-TRR-37 calls this method while holding the shared admission lock.
    pub fn new(initial_limit: f64, initial_rpm: f64) -> Self {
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

    /// Return the configured ceiling after applying provider authority.
    pub(crate) fn effective_max_limit(&self, configured_max: f64) -> f64 {
        match self.declared_limit {
            // A provider-declared zero is a real hard stop, not an absent
            // declaration. The configured limiter itself always has a
            // positive floor; only explicit provider authority may close a
            // lane completely.
            Some(limit) => limit.min(configured_max).max(0.0),
            None => configured_max.max(MIN_LIMIT),
        }
    }

    /// Return the whole-slot admission limit for this row.
    pub(crate) fn admission_limit(&self, configured_max: f64) -> f64 {
        let effective_max = self.effective_max_limit(configured_max);
        if effective_max < MIN_LIMIT {
            0.0
        } else {
            self.limit.min(effective_max).floor().max(MIN_LIMIT)
        }
    }

    /// Decay the recent rate-limit signal using its monotonic half-life.
    pub(crate) fn decay_recent(&mut self) {
        let elapsed = self.recent_updated.elapsed().as_secs_f64();
        if elapsed > 0.0 {
            self.recent_429 *= 2f64.powf(-elapsed / RECENT_429_HALF_LIFE_SECS);
            self.recent_updated = Instant::now();
        }
    }

    /// Refill RPM tokens from elapsed monotonic time.
    pub(crate) fn refill_rpm(&mut self) {
        let elapsed = self.rpm_updated.elapsed().as_secs_f64();
        self.rpm_updated = Instant::now();
        self.rpm_tokens =
            (self.rpm_tokens + elapsed * self.rpm / 60.0).min(rpm_burst_cap(self.rpm));
    }

    /// Recover concurrency and RPM toward their supplied ceilings while idle.
    pub(crate) fn drift(&mut self, max_limit: f64, max_rpm: f64) {
        let minutes = self.drift_updated.elapsed().as_secs_f64() / 60.0;
        if minutes <= 0.0 {
            return;
        }
        self.drift_updated = Instant::now();
        self.limit = (self.limit + minutes * DRIFT_LIMIT_PER_MIN).min(max_limit);
        self.rpm = (self.rpm + minutes * DRIFT_RPM_PER_MIN).min(max_rpm);
    }

    /// Reserve one concurrency slot and one RPM token when both are free.
    /// HV-TRR-37 calls this method while holding the shared admission lock.
    pub fn try_acquire(&mut self, max_limit: f64, max_rpm: f64) -> bool {
        let effective_max = self.effective_max_limit(max_limit);
        self.drift(effective_max, max_rpm);
        self.refill_rpm();
        if f64::from(self.in_flight) < self.admission_limit(max_limit) && self.rpm_tokens >= 1.0 {
            self.in_flight += 1;
            self.rpm_tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Apply admission-time recovery and refill, then report slot availability.
    /// HV-TRR-37 calls this method while holding the shared admission lock.
    pub fn has_free_slot(&mut self, max_limit: f64, max_rpm: f64) -> bool {
        let effective_max = self.effective_max_limit(max_limit);
        self.drift(effective_max, max_rpm);
        self.refill_rpm();
        f64::from(self.in_flight) < self.admission_limit(max_limit) && self.rpm_tokens >= 1.0
    }

    /// Release one in-flight request without changing learned capacity.
    /// HV-TRR-37 calls this method while holding the shared admission lock.
    pub fn release(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// Apply one successful request to the slow-start or additive-increase law.
    pub(crate) fn on_success(&mut self, max_limit: f64, max_rpm: f64) {
        let effective_max = self.effective_max_limit(max_limit);
        self.decay_recent();
        let step = if self.slow_start {
            SLOW_START_STEP
        } else {
            AI_STEP
        };
        self.limit = (self.limit + step).min(effective_max);
        self.rpm = (self.rpm + 1.0).min(max_rpm);
        self.recent_429 *= 1.0 - RATE_ALPHA;
    }

    /// Apply one burst rate-limit response with the configured decrease factor.
    pub(crate) fn on_burst_429(&mut self, configured_max: f64) {
        self.decay_recent();
        self.slow_start = false;
        let effective_max = self.effective_max_limit(configured_max);
        self.limit = if effective_max < MIN_LIMIT {
            0.0
        } else {
            (self.limit * MD_FACTOR).max(MIN_LIMIT).min(effective_max)
        };
        self.rpm = (self.rpm * MD_FACTOR).max(1.0);
        self.rpm_tokens = self.rpm_tokens.min(1.0);
        self.drift_updated = Instant::now();
        self.recent_429 = self.recent_429 * (1.0 - RATE_ALPHA) + RATE_ALPHA;
    }

    /// Return the current recent rate-limit signal after monotonic decay.
    pub(crate) fn recent_429(&mut self) -> f64 {
        self.decay_recent();
        self.recent_429
    }

    /// Set the provider-declared hard concurrency entitlement.
    pub(crate) fn set_concurrency_ceiling(&mut self, configured_max: f64, ceiling: u32) {
        let prior_effective_max = self.effective_max_limit(configured_max);
        let was_at_prior_ceiling = self.limit >= prior_effective_max;
        let ceiling = f64::from(ceiling);
        let first_declaration = self.declared_limit.is_none();
        self.declared_limit = Some(ceiling);
        let effective_max = self.effective_max_limit(configured_max);
        if (first_declaration && self.slow_start)
            || (effective_max > prior_effective_max && was_at_prior_ceiling)
        {
            self.limit = effective_max;
            self.slow_start = false;
        } else {
            self.limit = self.limit.min(effective_max);
        }
    }

    /// Remove provider authority while retaining learned capacity at the floor.
    pub(crate) fn clear_concurrency_ceiling(&mut self, configured_max: f64) {
        self.declared_limit = None;
        self.limit = self.limit.clamp(MIN_LIMIT, configured_max);
    }

    /// Apply elapsed-time updates and return all routing counters.
    pub(crate) fn snapshot(&mut self, max_limit: f64, max_rpm: f64) -> LaneSnapshot {
        let effective_max = self.effective_max_limit(max_limit);
        self.drift(effective_max, max_rpm);
        self.decay_recent();
        self.refill_rpm();
        LaneSnapshot {
            in_flight: self.in_flight,
            limit: self.limit,
            rpm_tokens: self.rpm_tokens,
            recent_429: self.recent_429,
            rpm: self.rpm,
        }
    }

    /// Return the stored counters without applying another time update.
    /// HV-TRR-37 calls this method while holding the shared admission lock.
    pub fn current_snapshot(&self) -> LaneSnapshot {
        LaneSnapshot {
            in_flight: self.in_flight,
            limit: self.limit,
            rpm_tokens: self.rpm_tokens,
            recent_429: self.recent_429,
            rpm: self.rpm,
        }
    }

    /// Compute a read-only view using elapsed time without mutating the row.
    pub(crate) fn probe(&self, max_limit: f64, max_rpm: f64) -> LaneSnapshot {
        let effective_max = self.effective_max_limit(max_limit);
        let drift_minutes = self.drift_updated.elapsed().as_secs_f64() / 60.0;
        let limit = (self.limit + drift_minutes * DRIFT_LIMIT_PER_MIN).min(effective_max);
        let rpm = (self.rpm + drift_minutes * DRIFT_RPM_PER_MIN).min(max_rpm);
        let rpm_elapsed = self.rpm_updated.elapsed().as_secs_f64();
        let rpm_tokens = (self.rpm_tokens + rpm_elapsed * rpm / 60.0).min(rpm_burst_cap(rpm));
        let recent_elapsed = self.recent_updated.elapsed().as_secs_f64();
        let recent_429 = self.recent_429 * 2f64.powf(-recent_elapsed / RECENT_429_HALF_LIFE_SECS);
        LaneSnapshot {
            in_flight: self.in_flight,
            limit,
            rpm_tokens,
            recent_429,
            rpm,
        }
    }

    /// Return the learned capacity pair used by persistence.
    pub(crate) fn learned(&self) -> (f64, f64) {
        (self.limit, self.rpm)
    }

    /// Seed learned capacity while preserving the limiter's configured bounds.
    pub(crate) fn restore(
        &mut self,
        initial_limit: f64,
        max_limit: f64,
        max_rpm: f64,
        limit: f64,
        rpm: f64,
    ) {
        let effective_max = self.effective_max_limit(max_limit);
        self.limit = limit.clamp(initial_limit.min(effective_max), effective_max);
        self.rpm = rpm.clamp(1.0, max_rpm);
        self.slow_start = false;
    }
}

#[cfg(test)]
mod tests {
    use super::LaneRow;
    use crate::admission::limiter::AdmissionLimiter;

    fn assert_trace_step(
        row: &mut LaneRow,
        limiter: &AdmissionLimiter,
        expected_limit: f64,
        expected_tokens: f64,
    ) {
        let row_view = row.snapshot(16.0, 60.0);
        let limiter_view = limiter.snapshot()["legacy"];
        let probe = limiter.admission_probe("legacy");
        assert_close(row_view.limit, limiter_view.1, "row and limiter limit");
        assert_close(
            row_view.rpm_tokens,
            probe.rpm_tokens,
            "row and limiter tokens",
        );
        assert_close(row_view.limit, expected_limit, "recorded limit");
        assert_close(row_view.rpm_tokens, expected_tokens, "recorded tokens");
        assert_eq!(row_view.in_flight, probe.in_flight);
        let mut keys: Vec<_> = limiter.snapshot().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, vec!["legacy".to_owned()]);
    }

    fn assert_close(left: f64, right: f64, label: &str) {
        assert!((left - right).abs() < 1e-2, "{label}: {left} != {right}");
    }

    #[test]
    fn recorded_trace_matches_limiter_arithmetic_and_tokens() {
        let mut row = LaneRow::new(2.0, 10.0);
        let limiter = AdmissionLimiter::with_limits(2, 16, 10, 60);

        assert!(row.try_acquire(16.0, 60.0));
        assert!(limiter.try_acquire("legacy"));
        assert_trace_step(&mut row, &limiter, 2.0, 2.0);

        assert!(row.try_acquire(16.0, 60.0));
        assert!(limiter.try_acquire("legacy"));
        assert_trace_step(&mut row, &limiter, 2.0, 1.0);

        row.release();
        limiter.release("legacy");
        assert_trace_step(&mut row, &limiter, 2.0, 1.0);

        row.on_success(16.0, 60.0);
        limiter.on_success("legacy");
        assert_trace_step(&mut row, &limiter, 3.0, 1.0);

        row.on_burst_429(16.0);
        limiter.on_burst_429("legacy");
        assert_trace_step(&mut row, &limiter, 2.1, 1.0);

        assert!(row.try_acquire(16.0, 60.0));
        assert!(limiter.try_acquire("legacy"));
        assert_trace_step(&mut row, &limiter, 2.1, 0.0);

        row.release();
        limiter.release("legacy");
        row.on_success(16.0, 60.0);
        limiter.on_success("legacy");
        assert_trace_step(&mut row, &limiter, 2.6, 0.0);

        row.on_burst_429(16.0);
        limiter.on_burst_429("legacy");
        assert_trace_step(&mut row, &limiter, 1.82, 0.0);
    }
}
