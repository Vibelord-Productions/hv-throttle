//! Per-account billing/health categorisation for `throttle accounts billing`.
//!
//! Pure classification of one account's live daemon status into the action its
//! operator must take, so the command can list accounts by "what do I do about
//! this one". It never logs in or mutates anything — the caller reads each
//! account's current status from the daemon and applies [`categorize`].

/// What an operator must do about an account, worst-actionable first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BillingCategory {
    /// Billing has lapsed (`past_due`/`inactive`) or the org is blocked — the
    /// operator must renew/pay in the provider's subscription portal. Re-auth
    /// does NOT fix this.
    FixBilling,
    /// Credentials are dead (disabled or auth-failed) — needs re-authentication,
    /// not payment.
    ReLogin,
    /// The weekly window is spent — recovers on its own at reset; nothing to do.
    Wait,
    /// Serving normally.
    Healthy,
}

impl BillingCategory {
    pub const fn label(self) -> &'static str {
        match self {
            BillingCategory::FixBilling => "FIX BILLING",
            BillingCategory::ReLogin => "RE-LOGIN",
            BillingCategory::Wait => "WAIT (exhausted)",
            BillingCategory::Healthy => "healthy",
        }
    }

    /// Stable snake_case key for the JSON wire.
    pub const fn key(self) -> &'static str {
        match self {
            BillingCategory::FixBilling => "fix_billing",
            BillingCategory::ReLogin => "re_login",
            BillingCategory::Wait => "wait",
            BillingCategory::Healthy => "healthy",
        }
    }
}

/// Plain-data view of one account's live status, as read from the daemon.
#[derive(Debug, Clone, Copy, Default)]
pub struct AccountFacts<'a> {
    pub disabled: bool,
    pub auth_failed: bool,
    /// Provider billing verdict, e.g. `"active"`, `"past_due"`, `"inactive"`.
    pub billing_status: Option<&'a str>,
    /// Inference access, e.g. `"allowed"`, `"organization_blocked"`.
    pub inference_access: Option<&'a str>,
    /// 7-day utilization as a percent (0..=100), if the provider reported it.
    pub util_7d_pct: Option<f64>,
}

/// Utilization at or above which the weekly window counts as spent.
const EXHAUSTED_PCT: f64 = 99.0;

/// Classify one account into the action its operator must take.
///
/// Order matters: a detached/auth-dead account needs re-login regardless of its
/// stale billing field, so `ReLogin` is checked before `FixBilling`. An
/// attached-but-billing-blocked account (the common lapse) then falls to
/// `FixBilling`; a spent weekly window to `Wait`; otherwise `Healthy`.
pub fn categorize(f: &AccountFacts<'_>) -> BillingCategory {
    if f.disabled || f.auth_failed {
        return BillingCategory::ReLogin;
    }
    let billing_lapsed = matches!(f.billing_status, Some("past_due") | Some("inactive"));
    let org_blocked = f.inference_access == Some("organization_blocked");
    if billing_lapsed || org_blocked {
        return BillingCategory::FixBilling;
    }
    if f.util_7d_pct.is_some_and(|u| u >= EXHAUSTED_PCT) {
        return BillingCategory::Wait;
    }
    BillingCategory::Healthy
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> AccountFacts<'static> {
        AccountFacts {
            disabled: false,
            auth_failed: false,
            billing_status: Some("active"),
            inference_access: Some("allowed"),
            util_7d_pct: Some(40.0),
        }
    }

    #[test]
    fn healthy_when_active_allowed_with_headroom() {
        assert_eq!(categorize(&facts()), BillingCategory::Healthy);
    }

    #[test]
    fn past_due_or_org_blocked_is_fix_billing() {
        let mut f = facts();
        f.billing_status = Some("past_due");
        assert_eq!(categorize(&f), BillingCategory::FixBilling);
        let mut f = facts();
        f.inference_access = Some("organization_blocked");
        assert_eq!(categorize(&f), BillingCategory::FixBilling);
        let mut f = facts();
        f.billing_status = Some("inactive");
        assert_eq!(categorize(&f), BillingCategory::FixBilling);
    }

    #[test]
    fn disabled_or_auth_failed_is_re_login_even_when_billing_looks_lapsed() {
        // A detached/dead account needs re-login, not a payment — auth wins over
        // a stale past_due field so it doesn't hide in the FIX BILLING list.
        let mut f = facts();
        f.disabled = true;
        f.billing_status = Some("past_due");
        assert_eq!(categorize(&f), BillingCategory::ReLogin);
        let mut f = facts();
        f.auth_failed = true;
        assert_eq!(categorize(&f), BillingCategory::ReLogin);
    }

    #[test]
    fn spent_weekly_window_is_wait() {
        let mut f = facts();
        f.util_7d_pct = Some(100.0);
        assert_eq!(categorize(&f), BillingCategory::Wait);
        // Just below the floor is still healthy.
        let mut f = facts();
        f.util_7d_pct = Some(98.0);
        assert_eq!(categorize(&f), BillingCategory::Healthy);
    }

    #[test]
    fn missing_signals_default_to_healthy() {
        let f = AccountFacts::default();
        assert_eq!(categorize(&f), BillingCategory::Healthy);
    }
}
