//! Throttle's adapter for the owner account selector.
//!
//! The adapter is the only place that knows the legacy router's concrete
//! `AccountConfig`, `StateStore`, and `RoutingSnapshot`. It asks
//! [`crate::router::select_account`] for each candidate in router order, then
//! gives those candidates to the credential-free owner selector. It does not
//! copy or reimplement router scoring.

use std::collections::HashSet;

use hv_inference::accounts::view::AccountsView;
use hv_inference::admission::owner::core::{Eligibility, ModelFamily, Tick};
use hv_inference::admission::owner::select::{
    select_account as select_owner_account, ScoredCandidate, SelectionCounter, SelectionResult,
};

use crate::config::{AccountConfig, RoutingStrategy};
use crate::router;
use crate::state::{RoutingSnapshot, StateStore};

/// Select one account for a grant using the legacy router's scored ordering.
///
/// `accounts`, `state`, and `snapshot` remain borrowed for this pass. The
/// returned result contains only an opaque [`AccountRef`](hv_contracts::account_identity::AccountRef)
/// and the pass sequence; it holds no credential, prompt, or response body.
/// The caller supplies `now` because the owner has no clock.
/// HV-TRR-37 wires this adapter to the `owner` key when the grant path is
/// composed.
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub fn select_for_grant(
    accounts: &[AccountConfig],
    state: &StateStore,
    snapshot: &RoutingSnapshot,
    view: &AccountsView,
    family: &ModelFamily,
    eligibility: &Eligibility,
    now: Tick,
    fingerprint: Option<&str>,
    expiry_soon_secs: u64,
    strategy: RoutingStrategy,
    burst_rpm_limit: u32,
    reserved: Option<&str>,
    counter: &mut SelectionCounter,
) -> SelectionResult {
    let mut tried: HashSet<String> = eligibility
        .exclude
        .iter()
        .map(|account| account.as_str().to_owned())
        .collect();
    let mut candidates = Vec::new();

    // Ask the existing router once per candidate. `tried` is the router's
    // established exclusion input, so this loop preserves its strategy,
    // pinned account, sticky account, cooldown, and burst behavior without a
    // second scoring implementation in the adapter.
    while let Some((account, _arm)) = router::select_account(
        accounts,
        state,
        snapshot,
        fingerprint,
        &tried,
        expiry_soon_secs,
        strategy,
        burst_rpm_limit,
        reserved,
    ) {
        let name = account.name.clone();
        if !tried.insert(name.clone()) {
            break;
        }
        let Ok(account_ref) = hv_contracts::account_identity::AccountRef::new(&name) else {
            // AccountConfig names are validated at configuration load. A
            // malformed value cannot become an owner identity if a caller
            // constructs a config directly in a test or an adapter.
            continue;
        };
        candidates.push(ScoredCandidate {
            account: account_ref,
            // The router has already established the order. Descending
            // sequence values preserve that order while allowing the owner to
            // apply its eligibility filters and stable tie behavior.
            score: (accounts.len() - candidates.len()) as f64,
            paid: false,
        });
    }

    select_owner_account(view, family, eligibility, now, &candidates, counter)
}
