//! Recorded parity snapshots for the grant-time owner selector.

use std::collections::HashSet;
use std::sync::Arc;

use hv_contracts::ident::Name;
use hv_inference::accounts::view::{AccountView, AccountsView, CredentialHandle};
use hv_inference::admission::owner::core::{AccountRef, Eligibility, ModelFamily, Tick};
use hv_inference::admission::owner::select::SelectionCounter;
use throttle::admission_selector::select_for_grant;
use throttle::config::{AccountConfig, RoutingStrategy, DEFAULT_FABLE_SUBSCRIPTION_SHARE};
use throttle::provider::Provider;
use throttle::router;
use throttle::state::StateStore;

const REVIEWED_DIFFERENCES: &[(&str, &str)] = &[];

#[derive(Clone, Copy)]
enum SnapshotMode {
    Fresh,
    PinnedB,
    StickyB,
    CooldownA,
    ExcludedA,
    ReservedB,
}

struct SnapshotFixture {
    name: &'static str,
    strategy: RoutingStrategy,
    mode: SnapshotMode,
    fingerprint: Option<&'static str>,
    reserved: Option<&'static str>,
}

impl SnapshotFixture {
    fn build(&self) -> Inputs {
        let accounts = vec![account("a"), account("b"), account("c")];
        let state = StateStore::new_empty();
        let mut eligibility = Eligibility {
            prefer: None,
            prefer_until: Tick(0),
            bound: None,
            exclude: Vec::new(),
            paid_allowed: true,
        };

        match self.mode {
            SnapshotMode::Fresh => {}
            SnapshotMode::PinnedB => state.set_pinned(Some("b".to_owned())),
            SnapshotMode::StickyB => state.set_sticky("fp", "b", 600_000),
            SnapshotMode::CooldownA => state.set_cooldown("a", 600_000),
            SnapshotMode::ExcludedA => eligibility.exclude.push(account_ref("a")),
            SnapshotMode::ReservedB => {}
        }

        Inputs {
            accounts,
            state: state.clone(),
            snapshot: state.routing_snapshot(),
            view: account_view(self.mode),
            family: family("claude"),
            eligibility,
            fingerprint: self.fingerprint,
            reserved: self.reserved,
        }
    }
}

struct Inputs {
    accounts: Vec<AccountConfig>,
    state: StateStore,
    snapshot: throttle::state::RoutingSnapshot,
    view: AccountsView,
    family: ModelFamily,
    eligibility: Eligibility,
    fingerprint: Option<&'static str>,
    reserved: Option<&'static str>,
}

fn account(name: &str) -> AccountConfig {
    AccountConfig {
        name: name.to_owned(),
        plan_type: "pro".to_owned(),
        provider: Provider::Anthropic,
        credential: None,
        broker_lease: None,
        upstream_url: None,
        model: None,
        fable_subscription_share: DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
    }
}

fn account_ref(name: &str) -> AccountRef {
    AccountRef::new(name).expect("recorded account reference")
}

fn family(name: &str) -> ModelFamily {
    ModelFamily(Name::new(name).expect("recorded model family"))
}

fn account_view(mode: SnapshotMode) -> AccountsView {
    let cooldown_a = matches!(mode, SnapshotMode::CooldownA).then_some(Tick(u64::MAX));
    AccountsView {
        revision: 1,
        accounts: [("a", cooldown_a), ("b", None), ("c", None)]
            .into_iter()
            .map(|(name, cooldown_until)| AccountView {
                account: account_ref(name),
                credential: CredentialHandle(7),
                families: Arc::from([family("claude")]),
                cooldown_until,
                family_cooldowns: Arc::from([]),
                quota_windows: Arc::from([]),
            })
            .collect::<Vec<_>>()
            .into(),
    }
}

fn fixtures() -> [SnapshotFixture; 13] {
    [
        SnapshotFixture {
            name: "all_strategies_skip_exhausted",
            strategy: RoutingStrategy::Reaper,
            mode: SnapshotMode::CooldownA,
            fingerprint: None,
            reserved: None,
        },
        SnapshotFixture {
            name: "all_strategies_and_pins_skip_production_rejected_window",
            strategy: RoutingStrategy::Cushion,
            mode: SnapshotMode::PinnedB,
            fingerprint: None,
            reserved: None,
        },
        SnapshotFixture {
            name: "all_strategies_skip_cooldown",
            strategy: RoutingStrategy::Maximus,
            mode: SnapshotMode::CooldownA,
            fingerprint: None,
            reserved: None,
        },
        SnapshotFixture {
            name: "pinned_account_beats_all_strategies",
            strategy: RoutingStrategy::Stagger,
            mode: SnapshotMode::PinnedB,
            fingerprint: None,
            reserved: None,
        },
        SnapshotFixture {
            name: "select_account_never_writes_the_sticky_map",
            strategy: RoutingStrategy::Carousel,
            mode: SnapshotMode::StickyB,
            fingerprint: Some("fp"),
            reserved: None,
        },
        SnapshotFixture {
            name: "carousel_cycles_in_order",
            strategy: RoutingStrategy::Carousel,
            mode: SnapshotMode::Fresh,
            fingerprint: None,
            reserved: None,
        },
        SnapshotFixture {
            name: "cushion_picks_lowest_binding",
            strategy: RoutingStrategy::Cushion,
            mode: SnapshotMode::Fresh,
            fingerprint: None,
            reserved: None,
        },
        SnapshotFixture {
            name: "cushion_tiebreaks_on_secondary_window",
            strategy: RoutingStrategy::Cushion,
            mode: SnapshotMode::Fresh,
            fingerprint: None,
            reserved: None,
        },
        SnapshotFixture {
            name: "optimal_spends_quota_with_the_highest_binding_sustainable_rate",
            strategy: RoutingStrategy::Optimal,
            mode: SnapshotMode::Fresh,
            fingerprint: None,
            reserved: None,
        },
        SnapshotFixture {
            name: "maximus_picks_fresh_over_depleted",
            strategy: RoutingStrategy::Maximus,
            mode: SnapshotMode::Fresh,
            fingerprint: None,
            reserved: None,
        },
        SnapshotFixture {
            name: "all_strategies_skip_health_check_failed",
            strategy: RoutingStrategy::Stagger,
            mode: SnapshotMode::CooldownA,
            fingerprint: None,
            reserved: None,
        },
        SnapshotFixture {
            name: "reserved_account_excluded_from_normal_rotation",
            strategy: RoutingStrategy::Carousel,
            mode: SnapshotMode::ReservedB,
            fingerprint: None,
            reserved: Some("b"),
        },
        SnapshotFixture {
            name: "stagger_concentrates_on_most_5h_utilized",
            strategy: RoutingStrategy::Stagger,
            mode: SnapshotMode::ExcludedA,
            fingerprint: None,
            reserved: None,
        },
    ]
}

#[test]
fn owner_selection_matches_router_for_recorded_routing_snapshots() {
    let mut differences = Vec::new();

    for fixture in fixtures() {
        let direct = fixture.build();
        let tried: HashSet<String> = direct
            .eligibility
            .exclude
            .iter()
            .map(|account| account.as_str().to_owned())
            .collect();
        let router_account = router::select_account(
            &direct.accounts,
            &direct.state,
            &direct.snapshot,
            fixture.fingerprint,
            &tried,
            1_800,
            fixture.strategy,
            0,
            fixture.reserved,
        )
        .map(|(account, _)| account_ref(&account.name));

        let adapter = fixture.build();
        let mut counter = SelectionCounter::new();
        let owner_account = select_for_grant(
            &adapter.accounts,
            &adapter.state,
            &adapter.snapshot,
            &adapter.view,
            &adapter.family,
            &adapter.eligibility,
            Tick(1),
            adapter.fingerprint,
            1_800,
            fixture.strategy,
            0,
            fixture.reserved,
            &mut counter,
        )
        .account;

        if router_account != owner_account {
            differences.push(fixture.name);
        }
    }

    differences.sort_unstable();
    let mut reviewed: Vec<_> = REVIEWED_DIFFERENCES
        .iter()
        .map(|(name, _reason)| *name)
        .collect();
    reviewed.sort_unstable();
    assert_eq!(differences, reviewed);
}
