//! The caller-clocked governor row for the admission owner.
//!
//! This row is the pure equivalent of the donor `RateGovernor`: a lazy token
//! bucket with a full initial burst and a refill floor of one request per
//! minute. The caller supplies every [`Tick`], so the row owns no clock.

use super::core::{Tick, WaitCause};

/// The refill period used by the donor governor, in milliseconds per minute.
const MINUTE_MS: f64 = 60_000.0;

/// The result of taking one token from the governor row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovernorDecision {
    /// A token was available and the request may proceed.
    Allowed,
    /// The governor has no token and should be checked again at `retry_at`.
    Delayed {
        /// The owner cause reported for a depleted governor.
        cause: WaitCause,
        /// The earliest caller-clock time at which one token can be ready.
        retry_at: Tick,
    },
}

/// Pure token-bucket state equivalent to `RateGovernor`.
///
/// `updated` is the last caller-supplied time used for lazy refill. Callers
/// must pass nondecreasing ticks from one owner clock epoch.
#[derive(Clone, Debug, PartialEq)]
pub struct GovernorRow {
    tokens: f64,
    updated: Tick,
    refill_rpm: f64,
    burst: f64,
}

impl GovernorRow {
    /// Creates a full bucket with the donor governor's minimum burst and rate.
    pub fn new(now: Tick, burst: f64, initial_rpm: f64) -> Self {
        let burst = burst.max(1.0);
        Self {
            tokens: burst,
            updated: now,
            refill_rpm: initial_rpm.max(1.0),
            burst,
        }
    }

    /// Attempts to consume one token after refilling through `now`.
    pub fn try_take(&mut self, now: Tick) -> bool {
        self.refill(now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }

    /// Attempts one token and preserves the owner wait cause when none exists.
    pub fn decision(&mut self, now: Tick) -> GovernorDecision {
        if self.try_take(now) {
            GovernorDecision::Allowed
        } else {
            GovernorDecision::Delayed {
                cause: WaitCause::Governor,
                retry_at: self.next_ready(now),
            }
        }
    }

    /// Sets the refill rate, retaining the donor floor of one request per minute.
    pub fn set_refill_rpm(&mut self, rpm: f64) {
        self.refill_rpm = rpm.max(1.0);
    }

    /// Returns the current refill rate in requests per minute.
    pub fn refill_rpm(&self) -> f64 {
        self.refill_rpm
    }

    /// Returns the current token balance for diagnostics and parity tests.
    pub fn tokens(&self) -> f64 {
        self.tokens
    }

    /// Returns the next caller-clock tick at which one token can be available.
    pub fn next_ready(&self, now: Tick) -> Tick {
        if self.tokens >= 1.0 {
            return now;
        }
        let needed = 1.0 - self.tokens;
        let delay = (needed * MINUTE_MS / self.refill_rpm).ceil() as u64;
        Tick(now.0.saturating_add(delay.max(1)))
    }

    fn refill(&mut self, now: Tick) {
        let elapsed_ms = now.0.saturating_sub(self.updated.0) as f64;
        self.updated = now;
        self.tokens = (self.tokens + elapsed_ms * self.refill_rpm / MINUTE_MS).min(self.burst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_sequence_matches_the_rate_governor_token_bucket() {
        let sequence: [(Tick, f64, f64); 7] = [
            (Tick(0), 3.0, 60.0),
            (Tick(0), 3.0, 60.0),
            (Tick(0), 3.0, 60.0),
            (Tick(0), 3.0, 60.0),
            (Tick(1_000), 3.0, 60.0),
            (Tick(60_000), 3.0, 60.0),
            (Tick(120_000), 3.0, 30.0),
        ];
        let mut row = GovernorRow::new(Tick(0), 3.0, 60.0);
        let mut reference_tokens = 3.0_f64;
        let mut reference_updated = Tick(0);
        let mut reference_rpm = 60.0_f64;

        for (now, burst, rpm) in sequence {
            if (rpm - reference_rpm).abs() > f64::EPSILON {
                row.set_refill_rpm(rpm);
                reference_rpm = rpm.max(1.0);
            }
            let elapsed = now.0.saturating_sub(reference_updated.0) as f64;
            reference_updated = now;
            reference_tokens =
                (reference_tokens + elapsed * reference_rpm / MINUTE_MS).min(burst.max(1.0));
            let expected = reference_tokens >= 1.0;
            if expected {
                reference_tokens -= 1.0;
            }
            assert_eq!(row.try_take(now), expected);
        }
    }

    #[test]
    fn depleted_governor_reports_its_cause() {
        let mut row = GovernorRow::new(Tick(0), 1.0, 60.0);
        assert_eq!(row.decision(Tick(0)), GovernorDecision::Allowed);
        assert_eq!(
            row.decision(Tick(0)),
            GovernorDecision::Delayed {
                cause: WaitCause::Governor,
                retry_at: Tick(1_000),
            }
        );
    }
}
