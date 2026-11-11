//! Account selection for one complete owner grant.
//!
//! The owner does not know how a route score is produced. The Throttle adapter
//! supplies candidates in router order, and this module applies the owner's
//! eligibility rules to that ordered view. The module stores only account
//! references and routing facts; it never stores credentials, prompts, or
//! response bodies.

use std::cmp::Ordering;

use crate::accounts::view::AccountsView;

use super::core::{AccountRef, Eligibility, ModelFamily, Tick};

/// One candidate scored by the existing Throttle router.
///
/// `score` is an opaque ordering value. The adapter owns its meaning and must
/// use the same router scoring as the legacy path. `paid` marks a candidate
/// that consumes paid capacity; it cannot bypass a request's paid permission.
#[derive(Clone, Debug, PartialEq)]
pub struct ScoredCandidate {
    /// The physical account reference, never a credential value.
    pub account: AccountRef,
    /// The router score. Higher values win; ties keep adapter order.
    pub score: f64,
    /// Whether this candidate requires the paid capacity row.
    pub paid: bool,
}

/// Counts owner selection passes.
///
/// The owner increments this counter exactly once before each grant decision.
/// It is an observation only and does not affect account order or capacity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelectionCounter {
    passes: u64,
}

impl SelectionCounter {
    /// Creates an empty counter for one owner epoch.
    pub const fn new() -> Self {
        Self { passes: 0 }
    }

    /// Records one selection pass and returns its one-based sequence number.
    pub fn record_pass(&mut self) -> u64 {
        self.passes = self
            .passes
            .checked_add(1)
            .expect("selection pass counter exhausted");
        self.passes
    }

    /// Returns the number of completed selection passes.
    pub const fn passes(self) -> u64 {
        self.passes
    }
}

/// The result of one owner selection pass.
///
/// `pass` identifies the observation sequence. `account` is absent when no
/// candidate satisfies the complete lease constraints at the supplied tick.
#[derive(Clone, Debug, PartialEq)]
pub struct SelectionResult {
    /// One-based pass sequence number.
    pub pass: u64,
    /// The selected account, if a complete feasible lease exists.
    pub account: Option<AccountRef>,
}

/// Select one account from the router-ordered candidates.
///
/// The function evaluates account, family, cooldown, hard-binding, exclusion,
/// soft-affinity, and paid-permission rules at `now`. It performs no I/O and
/// reads no clock. A soft preference restricts the set until `prefer_until`;
/// after expiry, the same queue turn is evaluated against all candidates.
pub fn select_account(
    view: &AccountsView,
    family: &ModelFamily,
    eligibility: &Eligibility,
    now: Tick,
    candidates: &[ScoredCandidate],
    counter: &mut SelectionCounter,
) -> SelectionResult {
    let pass = counter.record_pass();

    let mut feasible: Vec<&ScoredCandidate> = candidates
        .iter()
        .filter(|candidate| candidate_is_feasible(view, family, eligibility, now, candidate))
        .collect();

    // Keep the adapter's order for exact router tie behavior. Stable sorting
    // changes only a strict score ordering and therefore never invents a new
    // policy for ties.
    feasible.sort_by(|left, right| {
        right
            .score
            .partial_cmp(&left.score)
            .unwrap_or(Ordering::Equal)
    });

    let preferred = eligibility
        .prefer
        .as_ref()
        .filter(|_| now < eligibility.prefer_until);
    let account = preferred
        .and_then(|preferred| {
            feasible
                .iter()
                .find(|candidate| candidate.account == *preferred)
                .map(|candidate| candidate.account.clone())
        })
        .or_else(|| feasible.first().map(|candidate| candidate.account.clone()));

    SelectionResult { pass, account }
}

fn candidate_is_feasible(
    view: &AccountsView,
    family: &ModelFamily,
    eligibility: &Eligibility,
    now: Tick,
    candidate: &ScoredCandidate,
) -> bool {
    if eligibility
        .exclude
        .iter()
        .any(|excluded| excluded == &candidate.account)
        || eligibility
            .bound
            .as_ref()
            .is_some_and(|bound| bound != &candidate.account)
        || (candidate.paid && !eligibility.paid_allowed)
    {
        return false;
    }

    let Some(account) = view
        .accounts
        .iter()
        .find(|account| account.account == candidate.account)
    else {
        return false;
    };

    if !account.families.iter().any(|available| available == family) {
        return false;
    }
    if account.cooldown_until.is_some_and(|until| until > now) {
        return false;
    }
    account
        .family_cooldowns
        .iter()
        .find(|(cooldown_family, _)| cooldown_family == family)
        .is_none_or(|(_, until)| *until <= now)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hv_contracts::ident::Name;

    use super::*;
    use crate::accounts::view::{AccountView, CredentialHandle};

    fn account(value: &str) -> AccountRef {
        AccountRef::new(value).expect("account reference")
    }

    fn family(value: &str) -> ModelFamily {
        ModelFamily(Name::new(value).expect("family name"))
    }

    fn view(rows: &[(&str, &[&str])]) -> AccountsView {
        AccountsView {
            revision: 1,
            accounts: rows
                .iter()
                .map(|(name, families)| AccountView {
                    account: account(name),
                    credential: CredentialHandle(7),
                    families: families
                        .iter()
                        .map(|name| family(name))
                        .collect::<Vec<_>>()
                        .into(),
                    cooldown_until: None,
                    family_cooldowns: Arc::from([]),
                    quota_windows: Arc::from([]),
                })
                .collect::<Vec<_>>()
                .into(),
        }
    }

    fn candidates(names: &[(&str, f64, bool)]) -> Vec<ScoredCandidate> {
        names
            .iter()
            .map(|(name, score, paid)| ScoredCandidate {
                account: account(name),
                score: *score,
                paid: *paid,
            })
            .collect()
    }

    fn view_with_cooldown(rows: &[(&str, &[&str], Option<Tick>)]) -> AccountsView {
        AccountsView {
            revision: 1,
            accounts: rows
                .iter()
                .map(|(name, families, cooldown_until)| AccountView {
                    account: account(name),
                    credential: CredentialHandle(7),
                    families: families
                        .iter()
                        .map(|name| family(name))
                        .collect::<Vec<_>>()
                        .into(),
                    cooldown_until: *cooldown_until,
                    family_cooldowns: Arc::from([]),
                    quota_windows: Arc::from([]),
                })
                .collect::<Vec<_>>()
                .into(),
        }
    }

    fn eligibility() -> Eligibility {
        Eligibility {
            prefer: None,
            prefer_until: Tick(0),
            bound: None,
            exclude: Vec::new(),
            paid_allowed: true,
        }
    }

    #[test]
    fn selection_pass_count_matches_grants() {
        let rows = view(&[("acct-a", &["claude"]), ("acct-b", &["claude"])]);
        let mut counter = SelectionCounter::new();
        let result = select_account(
            &rows,
            &family("claude"),
            &eligibility(),
            Tick(1),
            &candidates(&[("acct-a", 0.9, false), ("acct-b", 0.8, false)]),
            &mut counter,
        );
        assert_eq!(result.account, Some(account("acct-a")));
        assert_eq!(result.pass, 1);
        assert_eq!(counter.passes(), 1);
    }

    #[test]
    fn excluded_account_never_wins_the_negative_leg() {
        let rows = view(&[("acct-a", &["claude"]), ("acct-b", &["claude"])]);
        let mut counter = SelectionCounter::new();
        let mut request = eligibility();
        request.exclude = vec![account("acct-a")];
        let result = select_account(
            &rows,
            &family("claude"),
            &request,
            Tick(1),
            &candidates(&[("acct-a", 1.0, false), ("acct-b", 0.1, false)]),
            &mut counter,
        );
        assert_eq!(result.account, Some(account("acct-b")));
    }

    #[test]
    fn binding_and_soft_affinity_expiry_have_distinct_rules() {
        let rows = view(&[("acct-a", &["claude"]), ("acct-b", &["claude"])]);
        let mut counter = SelectionCounter::new();
        let mut request = eligibility();
        request.prefer = Some(account("acct-b"));
        request.prefer_until = Tick(10);
        let before = select_account(
            &rows,
            &family("claude"),
            &request,
            Tick(9),
            &candidates(&[("acct-a", 1.0, false), ("acct-b", 0.1, false)]),
            &mut counter,
        );
        assert_eq!(before.account, Some(account("acct-b")));

        let after = select_account(
            &rows,
            &family("claude"),
            &request,
            Tick(10),
            &candidates(&[("acct-a", 1.0, false), ("acct-b", 0.1, false)]),
            &mut counter,
        );
        assert_eq!(after.account, Some(account("acct-a")));

        request.bound = Some(account("acct-b"));
        request.prefer = Some(account("acct-a"));
        let bound = select_account(
            &rows,
            &family("claude"),
            &request,
            Tick(20),
            &candidates(&[("acct-a", 2.0, false), ("acct-b", 0.1, false)]),
            &mut counter,
        );
        assert_eq!(bound.account, Some(account("acct-b")));
    }

    #[test]
    fn family_and_paid_constraints_make_feasible_sets_disjoint() {
        let rows = view(&[("acct-a", &["claude"]), ("acct-b", &["codex"])]);
        let mut counter = SelectionCounter::new();
        let mut request = eligibility();
        request.paid_allowed = false;
        let result = select_account(
            &rows,
            &family("claude"),
            &request,
            Tick(1),
            &candidates(&[("acct-a", 1.0, true), ("acct-b", 0.9, false)]),
            &mut counter,
        );
        assert_eq!(result.account, None);

        request.paid_allowed = true;
        let result = select_account(
            &rows,
            &family("claude"),
            &request,
            Tick(1),
            &candidates(&[("acct-a", 1.0, true), ("acct-b", 0.9, false)]),
            &mut counter,
        );
        assert_eq!(result.account, Some(account("acct-a")));
    }

    #[test]
    fn overlapping_account_sets_choose_highest_scored_common_account() {
        let rows = view(&[("acct-a", &["claude", "codex"]), ("acct-b", &["claude"])]);
        let mut counter = SelectionCounter::new();
        let result = select_account(
            &rows,
            &family("claude"),
            &eligibility(),
            Tick(1),
            &candidates(&[("acct-a", 0.8, false), ("acct-b", 0.9, false)]),
            &mut counter,
        );
        assert_eq!(result.account, Some(account("acct-b")));
    }

    #[test]
    fn hard_binding_short_cooldown_yields_no_account_until_it_expires() {
        let rows = view_with_cooldown(&[
            ("acct-a", &["claude"], None),
            ("acct-b", &["claude"], Some(Tick(11))),
        ]);
        let mut request = eligibility();
        request.bound = Some(account("acct-b"));
        let mut counter = SelectionCounter::new();
        let result = select_account(
            &rows,
            &family("claude"),
            &request,
            Tick(10),
            &candidates(&[("acct-a", 1.0, false), ("acct-b", 0.9, false)]),
            &mut counter,
        );
        assert_eq!(result.account, None);
    }

    #[test]
    fn hard_binding_long_cooldown_yields_bound_account_after_expiry() {
        let rows = view_with_cooldown(&[
            ("acct-a", &["claude"], None),
            ("acct-b", &["claude"], Some(Tick(10))),
        ]);
        let mut request = eligibility();
        request.bound = Some(account("acct-b"));
        let mut counter = SelectionCounter::new();
        let result = select_account(
            &rows,
            &family("claude"),
            &request,
            Tick(10),
            &candidates(&[("acct-a", 1.0, false), ("acct-b", 0.9, false)]),
            &mut counter,
        );
        assert_eq!(result.account, Some(account("acct-b")));
    }

    #[test]
    fn spill_thresholds_preserve_the_feasible_candidate_at_the_boundary() {
        let rows = view(&[("acct-a", &["claude"]), ("acct-b", &["claude"])]);
        let mut counter = SelectionCounter::new();
        let result = select_account(
            &rows,
            &family("claude"),
            &eligibility(),
            Tick(1),
            &candidates(&[("acct-a", 1.0, true), ("acct-b", 0.999, false)]),
            &mut counter,
        );
        assert_eq!(result.account, Some(account("acct-a")));
    }

    #[test]
    fn return_of_a_lease_after_a_money_refusal_restores_the_next_grant() {
        let rows = view(&[("acct-a", &["claude"]), ("acct-b", &["claude"])]);
        let mut refused = eligibility();
        refused.paid_allowed = false;
        let mut counter = SelectionCounter::new();
        let first = select_account(
            &rows,
            &family("claude"),
            &refused,
            Tick(1),
            &candidates(&[("acct-a", 1.0, true), ("acct-b", 0.5, false)]),
            &mut counter,
        );
        assert_eq!(first.account, Some(account("acct-b")));

        let mut returned = refused;
        returned.paid_allowed = true;
        let second = select_account(
            &rows,
            &family("claude"),
            &returned,
            Tick(2),
            &candidates(&[("acct-a", 1.0, true), ("acct-b", 0.5, false)]),
            &mut counter,
        );
        assert_eq!(second.account, Some(account("acct-a")));
    }

    #[test]
    fn waiter_only_account_a_can_serve_without_blocking_free_lane_account_b() {
        let rows = view(&[("acct-a", &["claude"]), ("acct-b", &["codex"])]);
        let mut counter = SelectionCounter::new();
        let claude = select_account(
            &rows,
            &family("claude"),
            &eligibility(),
            Tick(1),
            &candidates(&[("acct-a", 1.0, false), ("acct-b", 0.9, false)]),
            &mut counter,
        );
        assert_eq!(claude.account, Some(account("acct-a")));

        let codex = select_account(
            &rows,
            &family("codex"),
            &eligibility(),
            Tick(1),
            &candidates(&[("acct-a", 1.0, false), ("acct-b", 0.9, false)]),
            &mut counter,
        );
        assert_eq!(codex.account, Some(account("acct-b")));
    }
}
