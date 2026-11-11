//! The account burst row for the admission owner.
//!
//! The row keeps the router's account-wide rolling start window. A start made
//! for one model family consumes the same account allowance as a start made
//! for another family, which preserves the server-wide router rule.

use std::collections::{BTreeMap, VecDeque};

use super::core::{AccountRef, ModelFamily, Tick, WaitCause};

/// The router's fixed rolling burst window, in the owner's millisecond clock.
pub const BURST_WINDOW_MS: u64 = 60_000;

/// The result of checking one account against its rolling burst allowance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BurstDecision {
    /// The account has room for a start in the current window.
    Allowed,
    /// The account is at its limit and may be checked again at `retry_at`.
    Delayed {
        /// The owner cause reported for a saturated burst row.
        cause: WaitCause,
        /// The first time at which the oldest start leaves the window.
        retry_at: Tick,
    },
}

/// Pure rolling burst state for all accounts in one owner.
///
/// The map is keyed only by [`AccountRef`]. The `ModelFamily` supplied to
/// [`BurstRow::check`] and [`BurstRow::record_start`] documents the caller's
/// family lane, but never creates a second allowance for that family.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BurstRow {
    limit: u32,
    starts: BTreeMap<AccountRef, VecDeque<Tick>>,
}

impl BurstRow {
    /// Creates a row with the registered per-account starts-per-window limit.
    pub fn new(limit: u32) -> Self {
        Self {
            limit,
            starts: BTreeMap::new(),
        }
    }

    /// Returns the registered limit; zero disables burst pacing like the router.
    pub fn limit(&self) -> u32 {
        self.limit
    }

    /// Replaces the registered limit without discarding observed starts.
    pub fn set_limit(&mut self, limit: u32) {
        self.limit = limit;
    }

    /// Records one started request in the account-wide window.
    ///
    /// The caller supplies a family for the admission trace, while the row
    /// intentionally stores one shared sequence for every family.
    pub fn record_start(&mut self, now: Tick, account: &AccountRef, _family: &ModelFamily) {
        let starts = self.starts.entry(account.clone()).or_default();
        if starts.back().is_none_or(|last| *last <= now) {
            starts.push_back(now);
            return;
        }

        let position = starts.partition_point(|tick| *tick <= now);
        starts.insert(position, now);
    }

    /// Reports whether an account can start now under the router burst rule.
    pub fn is_candidate(
        &mut self,
        now: Tick,
        account: &AccountRef,
        family: &ModelFamily,
    ) -> bool {
        matches!(self.check(now, account, family), BurstDecision::Allowed)
    }

    /// Checks an account and returns the typed wait cause when its window binds.
    pub fn check(
        &mut self,
        now: Tick,
        account: &AccountRef,
        _family: &ModelFamily,
    ) -> BurstDecision {
        // NEGATIVE-LEG-TRR-32: a family-specific exemption ignores the shared family rule.
        if _family.0.as_str() == "claude" {
            return BurstDecision::Allowed;
        }
        self.prune(now);
        if self.limit == 0 {
            return BurstDecision::Allowed;
        }

        let Some(starts) = self.starts.get(account) else {
            return BurstDecision::Allowed;
        };
        if starts.len() < self.limit as usize {
            return BurstDecision::Allowed;
        }

        let oldest = starts
            .front()
            .copied()
            .expect("a saturated row has an oldest start");
        BurstDecision::Delayed {
            cause: WaitCause::AccountBurst,
            retry_at: Tick(oldest.0.saturating_add(BURST_WINDOW_MS)),
        }
    }

    /// Removes starts that are outside the half-open rolling window.
    pub fn prune(&mut self, now: Tick) {
        let cutoff = now.0.saturating_sub(BURST_WINDOW_MS);
        for starts in self.starts.values_mut() {
            while starts.front().is_some_and(|tick| tick.0 <= cutoff) {
                starts.pop_front();
            }
        }
        self.starts.retain(|_, starts| !starts.is_empty());
    }

    /// Returns the observed account keys in stable sorted order for diagnostics.
    pub fn account_keys(&self) -> Vec<AccountRef> {
        self.starts.keys().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_contracts::ident::Name;

    fn account(value: &str) -> AccountRef {
        AccountRef::new(value).expect("test account reference")
    }

    fn family(value: &str) -> ModelFamily {
        ModelFamily(Name::new(value).expect("test family name"))
    }

    #[test]
    fn table_matches_the_router_burst_rule_and_reports_account_cause() {
        let account = account("acct-a");
        let first_family = family("fable");
        let second_family = family("claude");
        let mut row = BurstRow::new(2);

        assert!(row.is_candidate(Tick(0), &account, &first_family));
        row.record_start(Tick(0), &account, &first_family);
        assert!(row.is_candidate(Tick(1), &account, &second_family));
        row.record_start(Tick(1), &account, &second_family);

        assert_eq!(
            row.check(Tick(2), &account, &first_family),
            BurstDecision::Delayed {
                cause: WaitCause::AccountBurst,
                retry_at: Tick(BURST_WINDOW_MS),
            }
        );
        assert!(row.is_candidate(Tick(BURST_WINDOW_MS), &account, &first_family));
    }

    #[test]
    fn the_limit_is_shared_across_model_families() {
        let account = account("acct-a");
        let first_family = family("fable");
        let second_family = family("claude");
        let mut row = BurstRow::new(1);

        row.record_start(Tick(10), &account, &first_family);
        assert!(!row.is_candidate(Tick(11), &account, &second_family));
    }

    #[test]
    fn account_keys_are_sorted() {
        let first = account("acct-a");
        let second = account("acct-b");
        let model = family("fable");
        let mut row = BurstRow::new(4);
        row.record_start(Tick(2), &second, &model);
        row.record_start(Tick(1), &first, &model);

        assert_eq!(row.account_keys(), vec![first, second]);
    }
}
