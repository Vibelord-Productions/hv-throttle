//! The pure paid-overflow spill rule.
//!
//! The caller supplies the expected subscription wait and the registered
//! `inference.overflow.spill_after_ms` value. This module reads neither a clock
//! nor configuration storage, and it carries no request, credential, money, or
//! response content.

/// Registered key read by the adapter that owns runtime configuration.
pub const SPILL_AFTER_KEY: &str = "inference.overflow.spill_after_ms";

/// The result of evaluating whether a subscription waiter may use paid
/// capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpillDecision {
    /// Keep waiting for subscription capacity.
    StaySubscription,
    /// Permit the paid row, subject to its own capacity and money authority.
    SpillToPaid,
}

/// Pure threshold policy for subscription-to-paid overflow.
///
/// A missing expected wait never spills. At the exact threshold, the request
/// spills, so a zero threshold permits every known wait when paid is allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpillRule {
    /// Registered wait threshold in monotonic milliseconds.
    pub spill_after_ms: u64,
}

impl SpillRule {
    /// Creates a rule from the registered threshold.
    pub const fn new(spill_after_ms: u64) -> Self {
        Self { spill_after_ms }
    }

    /// Evaluates the rule using a caller-computed expected subscription wait.
    pub const fn evaluate(
        &self,
        expected_subscription_wait_ms: Option<u64>,
        paid_allowed: bool,
    ) -> SpillDecision {
        if paid_allowed
            && matches!(expected_subscription_wait_ms, Some(wait_ms) if wait_ms >= self.spill_after_ms)
        {
            SpillDecision::SpillToPaid
        } else {
            SpillDecision::StaySubscription
        }
    }
}

/// Evaluates the registered spill threshold without constructing a policy.
///
/// This helper has the same boundary behavior as [`SpillRule::evaluate`]. It
/// exists for adapters that already carry the registered key as a scalar.
pub const fn should_spill(
    expected_subscription_wait_ms: Option<u64>,
    spill_after_ms: u64,
    paid_allowed: bool,
) -> bool {
    matches!(
        SpillRule::new(spill_after_ms).evaluate(expected_subscription_wait_ms, paid_allowed),
        SpillDecision::SpillToPaid
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spills_at_or_after_registered_wait() {
        let rule = SpillRule::new(100);
        assert_eq!(
            rule.evaluate(Some(99), true),
            SpillDecision::StaySubscription
        );
        assert_eq!(rule.evaluate(Some(100), true), SpillDecision::SpillToPaid);
        assert!(should_spill(Some(101), 100, true));
    }

    #[test]
    fn unknown_wait_and_denied_paid_access_never_spill() {
        let rule = SpillRule::new(0);
        assert_eq!(rule.evaluate(None, true), SpillDecision::StaySubscription);
        assert_eq!(
            rule.evaluate(Some(1), false),
            SpillDecision::StaySubscription
        );
    }

    #[test]
    fn threshold_key_is_stable() {
        assert_eq!(SPILL_AFTER_KEY, "inference.overflow.spill_after_ms");
    }
}
