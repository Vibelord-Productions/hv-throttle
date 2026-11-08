//! SEC-10 (subscription-economics wave E8, decision D9): the advisory handoff
//! at the `optimal` router boundary, driven through the public API only —
//! `StateStore::new_empty`, `routing_snapshot`, `pick_account`,
//! `optimal_scores` and `attach_advisory_estimates`. Feature-free, so it needs
//! no `[[test]]` block.
//!
//! Q26 (drift, stale calibration and rollback): with the flag off, or with any
//! stale, superseded, unsupported, conflicting or unusable estimate, the
//! production policy is unchanged; only a fresh `calibrated` or `bounded`
//! estimate changes a pick. The source here is a test table: no production
//! source exists (the seam ships INERT; its real-daemon driver is a
//! `throttle-rc` composition fed by the E7 `calibrations` section, after
//! operator gate G3, consumed only after the operator's G5 flip). Nothing here
//! claims the live seam works.
//!
//! D9's shape deviation (program §3.8, Deviations 6): the platform serves
//! per-class coefficient bounds, the router consumes a per-window cap.
//! `router::advisory_estimate_from_coefficients` is the one conversion; the
//! `q26_a_served_calibration_*` and `q26_a_candidate_regime_*` tests drive it
//! from `tests/fixtures/economics-composed/served-calibrations.json`, a
//! `fleet`-scope `calibrations` section body the platform's twin test
//! (`crates/throttle-platform/tests/pg_economics_composed.rs`,
//! `the_served_calibrations_fixture_is_the_platform_document_byte_for_value`)
//! parses into `EconomicsCalibrationsBody`, re-serializes unchanged, and
//! holds to what the platform can serve: one org-wide
//! `provenance.fold.applied_at` on every row beside each row's own
//! `computed_at`, the estimator's publication rule, and the drift list
//! `DRIFT_PAGE` derives from the candidate-regime rows: one notice per
//! regime opening, window slot and token class, naming its `regime_id`, and
//! `drift_saturated: false`. Since the E8 review's round 3 a saturated body
//! converts nothing (`q26_a_saturated_drift_list_refuses_every_conversion`)
//! and a carried-forward notice never extends a quarantine
//! (`q26_a_carried_forward_drift_notice_never_extends_the_quarantine`).
//! Since round 4 every served row carries its segment's per-request
//! `overhead` pair, which the conversion charges at the driver's request rate
//! and refuses when unknown
//! (`q26_a_positive_served_overhead_lowers_the_cap_and_an_unknown_one_is_refused`),
//! and the resolution keys the regime conflict and the staleness per window,
//! because a regime is a series'
//! (`q26_an_accounts_drifted_5h_series_beside_its_base_7d_series_is_consumed_on_both_windows`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use throttle::config::{AccountConfig, RouterConfig, RoutingStrategy};
use throttle::provider::Provider;
use throttle::router::{
    advisory_estimate_from_coefficients, optimal_scores, pick_account, resolve_advisory_caps,
    AdvisoryCaps, AdvisoryEstimate, AdvisoryEstimates, AdvisoryPublication, AdvisoryRefusal,
    AdvisoryWindow, CoefficientConversion, ServedCoefficient, ServedDriftNotice,
    ADVISORY_COEFFICIENT_UNIT, ADVISORY_OVERHEAD_UNIT, ADVISORY_TOKENS_PER_UNIT,
    ADVISORY_TOKEN_CLASSES,
};
use throttle::state::{RateLimitInfo, RoutingSnapshot, StateStore};

/// The estimator's seven publication words, copied by STRING from
/// `crates/throttle-platform/src/economics/estimator.rs` (`Publication::
/// as_str`, PRD §8 order). The root crate may not import the platform
/// (`scripts/rc-dependency-direction.sh`); the platform side pins the same
/// literal list.
const ESTIMATOR_PUBLICATION_WORDS: [&str; 7] = [
    "calibrated",
    "bounded",
    "below_resolution",
    "unidentifiable",
    "contaminated",
    "unstable",
    "unsupported",
];

/// A test source holding every estimate per account.
#[derive(Default)]
struct Table(HashMap<String, Vec<AdvisoryEstimate>>);

impl AdvisoryEstimates for Table {
    fn estimate(&self, account: &str, _now_secs: u64) -> Option<AdvisoryEstimate> {
        self.0.get(account).and_then(|held| held.first().cloned())
    }

    fn estimates(&self, account: &str, _now_secs: u64) -> Vec<AdvisoryEstimate> {
        self.0.get(account).cloned().unwrap_or_default()
    }
}

impl Table {
    fn with(mut self, account: &str, estimate: AdvisoryEstimate) -> Self {
        self.0.entry(account.to_owned()).or_default().push(estimate);
        self
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the wall clock is after the epoch")
        .as_secs()
}

fn account(name: &str) -> AccountConfig {
    AccountConfig {
        name: name.to_owned(),
        plan_type: "max".to_owned(),
        provider: Provider::Anthropic,
        credential: None,
        broker_lease: None,
        upstream_url: None,
        model: None,
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
    }
}

fn five_hour(utilization: f64, reset_5h: u64) -> RateLimitInfo {
    RateLimitInfo {
        utilization_5h: Some(utilization),
        reset_5h: Some(reset_5h),
        status_5h: Some("allowed".to_owned()),
        ..Default::default()
    }
}

/// Two accounts with EWMA-calibrated 5h caps driven through the public
/// calibration path (anchor headers, local token count, fresh headers):
/// `alpha` at 45% and `beta` at 50% of the same window, both calibrated to
/// one million tokens. Without an advisory cap `alpha` (index 0.55/0.8) beats
/// `beta` (0.50/0.8); a consumable advisory cap of two million on `beta`
/// lifts its weight to 2 and moves the pick.
fn calibrated_pool() -> (Vec<AccountConfig>, StateStore) {
    let accounts = vec![account("alpha"), account("beta")];
    let state = StateStore::new_empty();
    let reset_5h = now_secs() + 4 * 3600;
    for (name, utilization) in [("alpha", 0.45), ("beta", 0.50)] {
        state.update_rate_limits(name, five_hour(0.0, reset_5h));
        let tokens = (1.0e6 * utilization) as u64;
        state.record_usage(name, tokens, 0);
        state.update_rate_limits(name, five_hour(utilization, reset_5h));
    }
    let caps = state.cap_estimates_snapshot();
    for name in ["alpha", "beta"] {
        let cap = caps[name].cap_5h;
        assert!(
            (cap - 1.0e6).abs() < 1.0,
            "{name}: the EWMA cap is calibrated by the public path ({cap})"
        );
    }
    (accounts, state)
}

/// `alpha` calibrated to one million tokens and `beta` to half a million, by
/// the same public path as [`calibrated_pool`], so the pool mean is 750 000
/// and `beta`'s own EWMA weight is 2/3 rather than the neutral 1. On this pool
/// a cap that reached `optimal_score` moves `beta`'s score even when
/// `window_sustainable_index` falls back to the neutral weight for it (a zero,
/// negative or non-finite cap): on [`calibrated_pool`] both EWMA weights are
/// already the neutral 1, so a score comparison there cannot see an unusable
/// cap that slipped past `advisory_caps`.
fn uneven_pool() -> (Vec<AccountConfig>, StateStore) {
    let accounts = vec![account("alpha"), account("beta")];
    let state = StateStore::new_empty();
    let reset_5h = now_secs() + 4 * 3600;
    for (name, utilization, cap) in [("alpha", 0.45, 1.0e6), ("beta", 0.50, 5.0e5)] {
        state.update_rate_limits(name, five_hour(0.0, reset_5h));
        let tokens = (cap * utilization) as u64;
        state.record_usage(name, tokens, 0);
        state.update_rate_limits(name, five_hour(utilization, reset_5h));
    }
    let caps = state.cap_estimates_snapshot();
    for (name, expected) in [("alpha", 1.0e6), ("beta", 5.0e5)] {
        let cap = caps[name].cap_5h;
        assert!(
            (cap - expected).abs() < 1.0,
            "{name}: the EWMA cap is calibrated by the public path ({cap}, expected {expected})"
        );
    }
    (accounts, state)
}

fn estimate(publication: AdvisoryPublication, cap_5h: Option<f64>) -> AdvisoryEstimate {
    let now = now_secs();
    AdvisoryEstimate {
        cap_5h_tokens: cap_5h,
        cap_7d_tokens: None,
        publication,
        regime: "regime-a".to_owned(),
        estimator_version: "fixture".to_owned(),
        observed_at_secs: now - 600,
        valid_until_secs: now + 3600,
        superseded_by: None,
    }
}

fn pick(accounts: &[AccountConfig], state: &StateStore) -> Option<String> {
    let snap = state.routing_snapshot();
    pick_account(
        accounts,
        state,
        &snap,
        None,
        &HashSet::new(),
        600_000,
        1800,
        RoutingStrategy::Optimal,
        0,
        None,
    )
    .map(|chosen| chosen.name.clone())
}

/// The `optimal` score vector `pick_account` ranks for the whole pool on
/// `snap` (`router::optimal_scores`, which the optimal arm itself calls).
fn scores(
    accounts: &[AccountConfig],
    state: &StateStore,
    snap: &RoutingSnapshot,
) -> Vec<(String, f64)> {
    let candidates: Vec<&AccountConfig> = accounts.iter().collect();
    optimal_scores(&candidates, state, snap, 0)
        .into_iter()
        .map(|(account, score, _)| (account.name.clone(), score))
        .collect()
}

fn cap_estimates_json(state: &StateStore) -> serde_json::Value {
    serde_json::to_value(state.cap_estimates_snapshot()).expect("cap estimates serialize")
}

/// The pre-E8 pick on a fresh copy of the pool, with nothing attached.
fn pre_e8_pick() -> Option<String> {
    let (accounts, state) = calibrated_pool();
    pick(&accounts, &state)
}

#[test]
fn q26_flag_default_false_never_consumes_an_attached_calibrated_estimate() {
    let (accounts, state) = calibrated_pool();
    let before_pick = pick(&accounts, &state);
    let before_caps = cap_estimates_json(&state);
    assert_eq!(before_pick.as_deref(), Some("alpha"));

    // No `[router]` table: the resolved default is off.
    let flag = RouterConfig::default().advisory_estimates;
    assert!(!flag, "[router].advisory_estimates defaults to false (D9)");
    let source = Table::default().with(
        "beta",
        estimate(AdvisoryPublication::Calibrated, Some(2.0e6)),
    );
    assert!(state.attach_advisory_estimates(flag, Arc::new(source)));

    for _ in 0..3 {
        assert_eq!(
            pick(&accounts, &state),
            before_pick,
            "an attached fresh calibrated estimate is never consumed with the flag off"
        );
    }
    assert_eq!(
        cap_estimates_json(&state),
        before_caps,
        "the EWMA cap estimates are untouched"
    );
}

#[test]
fn q26_a_stale_estimate_is_never_consumed_and_the_cap_estimate_path_decides() {
    let (accounts, state) = calibrated_pool();
    let stale = AdvisoryEstimate {
        valid_until_secs: now_secs() - 1,
        ..estimate(AdvisoryPublication::Calibrated, Some(2.0e6))
    };
    assert!(state.attach_advisory_estimates(true, Arc::new(Table::default().with("beta", stale))));
    assert_eq!(
        pick(&accounts, &state),
        pre_e8_pick(),
        "a stale estimate falls back to the CapEstimate path"
    );
    assert_eq!(pick(&accounts, &state).as_deref(), Some("alpha"));
}

#[test]
fn q26_unsupported_unidentifiable_contaminated_unstable_below_resolution_fall_back() {
    let baseline = pre_e8_pick();
    assert_eq!(baseline.as_deref(), Some("alpha"));
    for publication in AdvisoryPublication::ALL {
        let (accounts, state) = calibrated_pool();
        let source = Table::default().with("beta", estimate(publication, Some(2.0e6)));
        assert!(state.attach_advisory_estimates(true, Arc::new(source)));
        let chosen = pick(&accounts, &state);
        match publication {
            AdvisoryPublication::Calibrated | AdvisoryPublication::Bounded => assert_eq!(
                chosen.as_deref(),
                Some("beta"),
                "{}: a fresh consumable estimate changes the pick",
                publication.as_str()
            ),
            _ => assert_eq!(
                chosen,
                baseline,
                "{}: falls back to the existing policy",
                publication.as_str()
            ),
        }
    }
}

#[test]
fn q26_conflicting_regimes_for_one_account_fall_back() {
    let (accounts, state) = calibrated_pool();
    let first = estimate(AdvisoryPublication::Calibrated, Some(2.0e6));
    let second = AdvisoryEstimate {
        regime: "regime-b".to_owned(),
        cap_5h_tokens: Some(3.0e6),
        ..first.clone()
    };
    let source = Table::default().with("beta", first).with("beta", second);
    assert!(state.attach_advisory_estimates(true, Arc::new(source)));
    assert_eq!(
        pick(&accounts, &state),
        pre_e8_pick(),
        "two estimates naming different regimes for one account are a conflict"
    );

    // The same two estimates agreeing on the regime are consumed.
    let (accounts, state) = calibrated_pool();
    let agreeing = Table::default()
        .with(
            "beta",
            estimate(AdvisoryPublication::Calibrated, Some(2.0e6)),
        )
        .with("beta", estimate(AdvisoryPublication::Bounded, Some(3.0e6)));
    assert!(state.attach_advisory_estimates(true, Arc::new(agreeing)));
    assert_eq!(pick(&accounts, &state).as_deref(), Some("beta"));
}

#[test]
fn q26_rollback_flag_off_restores_the_existing_policy_on_the_same_snapshot() {
    let (accounts, state) = calibrated_pool();
    let snap = state.routing_snapshot();
    let pre_e8 = scores(&accounts, &state, &snap);
    let pick_on = |state: &StateStore| {
        pick_account(
            &accounts,
            state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Optimal,
            0,
            None,
        )
        .map(|chosen| chosen.name.clone())
    };
    let pre_e8_choice = pick_on(&state);
    assert_eq!(pre_e8_choice.as_deref(), Some("alpha"));

    let source = Table::default().with(
        "beta",
        estimate(AdvisoryPublication::Calibrated, Some(2.0e6)),
    );
    assert!(state.attach_advisory_estimates(true, Arc::new(source)));
    assert_eq!(
        pick_on(&state).as_deref(),
        Some("beta"),
        "the flag on consumes"
    );
    let advised = scores(&accounts, &state, &snap);
    assert!(
        advised[1].1 > pre_e8[1].1,
        "beta's weight rose: {advised:?}"
    );

    assert!(state.set_advisory_estimates_enabled(false), "rollback");
    assert_eq!(pick_on(&state), pre_e8_choice, "rollback restores the pick");
    let rolled_back = scores(&accounts, &state, &snap);
    assert_eq!(rolled_back.len(), pre_e8.len());
    for ((name, before), (rolled_name, after)) in pre_e8.iter().zip(&rolled_back) {
        assert_eq!(name, rolled_name);
        assert!(
            (before - after).abs() <= 1e-12,
            "{name}: the rolled-back score equals pre-E8 ({before} vs {after})"
        );
    }

    // A second attach never replaces the first source or its switch.
    let other = Table::default().with(
        "alpha",
        estimate(AdvisoryPublication::Calibrated, Some(1.0e5)),
    );
    assert!(!state.attach_advisory_estimates(true, Arc::new(other)));
    assert_eq!(pick_on(&state), pre_e8_choice);
}

#[test]
fn q26_an_unusable_cap_is_never_consumed_as_free_or_zero() {
    // The score comparison binds on the uneven pool: a usable cap on `beta`
    // moves its score bits there (the detector's positive control).
    {
        let (accounts, state) = uneven_pool();
        let snap = state.routing_snapshot();
        let existing = scores(&accounts, &state, &snap);
        let source = Table::default().with(
            "beta",
            estimate(AdvisoryPublication::Calibrated, Some(1.0e6)),
        );
        assert!(state.attach_advisory_estimates(true, Arc::new(source)));
        let advised = scores(&accounts, &state, &snap);
        assert_eq!(advised[1].0, "beta");
        assert_ne!(
            advised[1].1.to_bits(),
            existing[1].1.to_bits(),
            "a consumed cap moves beta's score on the uneven pool: {existing:?} vs {advised:?}"
        );
    }
    let baseline = pre_e8_pick();
    for unusable in [0.0, -2.0e6, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        // On the uneven pool an unusable cap that reached the score would
        // replace beta's 2/3 EWMA weight with the neutral 1.
        let (accounts, state) = uneven_pool();
        let snap = state.routing_snapshot();
        let existing = scores(&accounts, &state, &snap);
        let source = Table::default().with(
            "beta",
            estimate(AdvisoryPublication::Calibrated, Some(unusable)),
        );
        assert!(state.attach_advisory_estimates(true, Arc::new(source)));
        let advised = scores(&accounts, &state, &snap);
        assert_eq!(
            advised
                .iter()
                .map(|(_, score)| score.to_bits())
                .collect::<Vec<_>>(),
            existing
                .iter()
                .map(|(_, score)| score.to_bits())
                .collect::<Vec<_>>(),
            "a {unusable} cap never reaches the score on the uneven pool"
        );

        let (accounts, state) = calibrated_pool();
        let source = Table::default().with(
            "beta",
            estimate(AdvisoryPublication::Calibrated, Some(unusable)),
        );
        assert!(state.attach_advisory_estimates(true, Arc::new(source)));
        assert_eq!(
            pick(&accounts, &state),
            baseline,
            "a {unusable} cap is never consumed"
        );
        // An unusable cap must not demote either: the score is pre-E8's.
        let snap = state.routing_snapshot();
        let advised = scores(&accounts, &state, &snap);
        assert!(state.set_advisory_estimates_enabled(false));
        let fallback = scores(&accounts, &state, &snap);
        assert_eq!(
            advised
                .iter()
                .map(|(_, score)| score.to_bits())
                .collect::<Vec<_>>(),
            fallback
                .iter()
                .map(|(_, score)| score.to_bits())
                .collect::<Vec<_>>(),
            "{unusable}"
        );
    }
}

#[test]
fn the_edge_publication_words_mirror_the_estimator_vocabulary_by_string() {
    let edge: Vec<&str> = AdvisoryPublication::ALL
        .iter()
        .map(|publication| publication.as_str())
        .collect();
    assert_eq!(edge, ESTIMATOR_PUBLICATION_WORDS);
    let consumable: Vec<&str> = AdvisoryPublication::ALL
        .iter()
        .filter(|publication| publication.is_consumable())
        .map(|publication| publication.as_str())
        .collect();
    assert_eq!(consumable, ["calibrated", "bounded"]);
}

#[test]
fn q26_a_superseded_estimate_is_never_consumed() {
    let (accounts, state) = calibrated_pool();
    let superseded = AdvisoryEstimate {
        superseded_by: Some("result-2".to_owned()),
        ..estimate(AdvisoryPublication::Calibrated, Some(2.0e6))
    };
    assert!(
        state.attach_advisory_estimates(true, Arc::new(Table::default().with("beta", superseded)))
    );
    assert_eq!(
        pick(&accounts, &state),
        pre_e8_pick(),
        "a superseded result falls back to the CapEstimate path"
    );
    let snap = state.routing_snapshot();
    let advised = scores(&accounts, &state, &snap);
    assert!(state.set_advisory_estimates_enabled(false));
    let fallback = scores(&accounts, &state, &snap);
    assert_eq!(
        advised
            .iter()
            .map(|(_, score)| score.to_bits())
            .collect::<Vec<_>>(),
        fallback
            .iter()
            .map(|(_, score)| score.to_bits())
            .collect::<Vec<_>>(),
        "a superseded cap never reaches the score"
    );
}

// ── D9's conversion: a served `calibrations` body into one estimate ─────────

/// A served `calibrations` section body (E7, `EconomicsCalibrationsBody`, the
/// `fleet` scope: masked `account_ref`s). SYNTHETIC, twelve rows in
/// `CALIBRATION_RESULTS_PAGE` order:
/// * account B (`account-fedcba987654`): one 5h segment computed
///   2026-10-26T08:00:00.75Z under a CANDIDATE regime a drift quarantine
///   opened, so the body serves its four drift notices (`DRIFT_PAGE`);
/// * account A (`account-0123456789ab`): one base-regime 5h segment computed
///   09:00:00.25Z and one base-regime 7d segment computed 09:30:00.5Z.
///
/// Every row's `provenance.fold.applied_at` is the organization's newest
/// apply, 2026-10-27T09:00:00Z, one value on every row; a row is dated by its
/// own `computed_at`.
const SERVED_CALIBRATIONS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/economics-composed/served-calibrations.json"
);

/// The class words, the unit and the scale copied by STRING from the
/// platform (`economics::estimator::TokenClass::as_str`,
/// `economics::calibrate::RESULT_UNIT`, `economics::estimator::
/// TOKENS_PER_UNIT`); the platform's twin test pins the same literals.
const PLATFORM_TOKEN_CLASSES: [&str; 4] = ["input", "cache_read", "cache_write", "output"];
const PLATFORM_COEFFICIENT_UNIT: &str = "meter_units_per_mtok";
/// `economics::estimator::OVERHEAD_UNIT`, by string (E8 review round 4).
const PLATFORM_OVERHEAD_UNIT: &str = "meter_units_per_request";

/// The masked accounts the fixture serves, and B's candidate regime.
const ACCOUNT_A: &str = "account-0123456789ab";
const ACCOUNT_B: &str = "account-fedcba987654";
const CANDIDATE_REGIME: &str = "00000000-0000-4000-8000-0000000000b1";
/// A candidate regime of some other series the fixture does not serve: a
/// later drift anywhere in the organization (notices name no account).
const OTHER_REGIME: &str = "00000000-0000-4000-8000-0000000000c2";

/// The served instants, epoch seconds: A's 5h segment (09:00:00), A's 7d
/// segment (09:30:00), B's candidate segment (08:00:00), all on 2026-10-26,
/// and the org-wide `applied_at` (2026-10-27T09:00:00Z).
const A_5H_COMPUTED: u64 = 1_793_005_200;
const A_7D_COMPUTED: u64 = 1_793_007_000;
const B_5H_COMPUTED: u64 = 1_793_001_600;
const ORG_APPLIED_AT: u64 = 1_793_091_600;

/// The driver's inputs the served body does not carry: a `percent` meter's
/// full scale, the account's token mix (input, cache read, cache write,
/// output), its request rate (20 upstream attempts per million tokens, 50 000
/// tokens an attempt) and a six-hour validity horizon.
const FULL_SCALE_PERCENT: f64 = 100.0;
const TOKEN_MIX: [f64; 4] = [0.2, 0.7, 0.05, 0.05];
const REQUESTS_PER_MTOK: f64 = 20.0;
const HORIZON_SECS: u64 = 6 * 3600;

/// The served overhead upper bounds, meter units per upstream request: A's
/// 5h segment, A's 7d segment, and B's candidate 5h segment.
const A_5H_OVERHEAD: f64 = 0.0025;
const A_7D_OVERHEAD: f64 = 0.0001;
const B_5H_OVERHEAD: f64 = 0.003;

/// `YYYY-MM-DDTHH:MM:SS[.fraction]Z` (UTC) as epoch seconds, the fraction
/// dropped (days from the civil date).
fn utc_secs(text: &str) -> u64 {
    let number = |range: std::ops::Range<usize>| -> i64 {
        text[range].parse().expect("a served RFC 3339 instant")
    };
    let fraction = &text[19..text.len() - 1];
    assert!(
        text.len() >= 20
            && text.ends_with('Z')
            && (fraction.is_empty()
                || (fraction.len() > 1
                    && fraction.starts_with('.')
                    && fraction[1..].bytes().all(|byte| byte.is_ascii_digit()))),
        "{text}"
    );
    let (year, month, day) = (number(0..4), number(5..7), number(8..10));
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let secs = days * 86_400 + number(11..13) * 3600 + number(14..16) * 60 + number(17..19);
    u64::try_from(secs).expect("after the epoch")
}

fn served_body() -> serde_json::Value {
    let text = std::fs::read_to_string(SERVED_CALIBRATIONS)
        .unwrap_or_else(|error| panic!("{SERVED_CALIBRATIONS}: {error}"));
    serde_json::from_str(&text).expect("the served body is JSON")
}

/// Every served row in the fields the conversion reads, copied verbatim by
/// the key paths the platform serializes, as the driver copies them: all
/// three coefficient texts (`bounds.lower.value`, `estimate.value`,
/// `bounds.upper.value`), so the CONVERSION is what picks the bound, the
/// overhead's upper bound and unit (`overhead.upper`), and the row's OWN
/// `computed_at`, never the org-wide `provenance.fold.applied_at`.
fn served_rows(body: &serde_json::Value) -> Vec<ServedCoefficient> {
    let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
    body["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|row| ServedCoefficient {
            account_ref: text(&row["subject"]["account_ref"]),
            provider: text(&row["provider"]).expect("provider"),
            model: text(&row["model"]),
            window: text(&row["window"]).expect("window"),
            class: text(&row["class"]).expect("class"),
            unit: text(&row["unit"]).expect("unit"),
            publication_state: text(&row["publication_state"]).expect("publication_state"),
            lower: text(&row["bounds"]["lower"]["value"]),
            estimate: text(&row["estimate"]["value"]),
            upper: text(&row["bounds"]["upper"]["value"]),
            overhead_upper: text(&row["overhead"]["upper"]["value"]),
            overhead_unit: text(&row["overhead"]["upper"]["unit"]),
            regime_id: text(&row["regime_id"]),
            superseded_by: text(&row["superseded_by"]),
            estimator_version: text(&row["estimator_version"]).expect("estimator_version"),
            computed_at_secs: row["computed_at"].as_str().map(utc_secs),
        })
        .collect()
}

/// The served `drift[]` notices, each with the regime it opens.
fn served_notices(body: &serde_json::Value) -> Vec<ServedDriftNotice> {
    body["drift"]
        .as_array()
        .expect("fleet serves the drift list")
        .iter()
        .map(|notice| ServedDriftNotice {
            window: notice["window_kind_native"]
                .as_str()
                .expect("window")
                .into(),
            class: notice["class"].as_str().expect("class").into(),
            detected_at_secs: utc_secs(notice["detected_at"].as_str().expect("detected_at")),
            regime_id: notice["regime_id"].as_str().map(str::to_owned),
        })
        .collect()
}

/// The body's `drift_saturated`, as the driver reads it: `true` when the
/// body serves `true` or omits the word (an unread list is never complete).
fn served_drift_saturated(body: &serde_json::Value) -> bool {
    body["drift_saturated"].as_bool().unwrap_or(true)
}

/// The driver's join: one account's rows for one window.
fn rows_of(
    rows: &[ServedCoefficient],
    account: &str,
    window: AdvisoryWindow,
) -> Vec<ServedCoefficient> {
    rows.iter()
        .filter(|row| row.account_ref.as_deref() == Some(account) && row.window == window.slot())
        .cloned()
        .collect()
}

/// A notice for `class` in `window` at `detected_at_secs`, opening `regime`
/// (`None`: a document that does not serve the regime).
fn notice(
    window: AdvisoryWindow,
    class: &str,
    detected_at_secs: u64,
    regime: Option<&str>,
) -> ServedDriftNotice {
    ServedDriftNotice {
        window: window.slot().into(),
        class: class.into(),
        detected_at_secs,
        regime_id: regime.map(str::to_owned),
    }
}

/// The same rows with `pick`'s text in the upper slot: what a conversion
/// that read that bound would see.
fn with_upper_from(
    rows: &[ServedCoefficient],
    pick: impl Fn(&ServedCoefficient) -> Option<String>,
) -> Vec<ServedCoefficient> {
    rows.iter()
        .map(|row| ServedCoefficient {
            upper: pick(row),
            ..row.clone()
        })
        .collect()
}

/// The same rows dated by the org-wide `provenance.fold.applied_at`: what a
/// driver that keyed the conversion on it would hand over.
fn dated_by_applied_at(rows: &[ServedCoefficient]) -> Vec<ServedCoefficient> {
    rows.iter()
        .map(|row| ServedCoefficient {
            computed_at_secs: Some(ORG_APPLIED_AT),
            ..row.clone()
        })
        .collect()
}

fn convert_for(
    account: &str,
    window: AdvisoryWindow,
    rows: &[ServedCoefficient],
    mix: [f64; 4],
    drift: &[ServedDriftNotice],
) -> Result<AdvisoryEstimate, AdvisoryRefusal> {
    advisory_estimate_from_coefficients(&CoefficientConversion {
        window,
        account_ref: account,
        full_scale_meter_units: FULL_SCALE_PERCENT,
        token_mix: mix,
        requests_per_mtok: REQUESTS_PER_MTOK,
        horizon_secs: HORIZON_SECS,
        coefficients: rows,
        drift_notices: drift,
        // The fixture body's word (`served_drift_saturated`, asserted
        // `false` in the first conversion arm); the saturated body is
        // `q26_a_saturated_drift_list_refuses_every_conversion`'s.
        drift_saturated: false,
    })
}

/// Account A's 5h conversion.
fn convert(
    rows: &[ServedCoefficient],
    mix: [f64; 4],
    drift: &[ServedDriftNotice],
) -> Result<AdvisoryEstimate, AdvisoryRefusal> {
    convert_for(ACCOUNT_A, AdvisoryWindow::FiveHour, rows, mix, drift)
}

/// The conversion reads the UPPER coefficient and overhead bounds: Σ mix ·
/// upper = 0.2 × 0.35 + 0.7 × 0.03 + 0.05 × 0.50 + 0.05 × 1.68 = 0.2 meter
/// units per million tokens, plus 20 attempts × 0.0025 per attempt = 0.05
/// for the requests that carry them (E8 review round 4), so a 100-point
/// meter carries 100 / 0.25 × 10^6 = 400 000 000 tokens a window.
/// DETECTOR: every row carries both bounds and the calibrated rows their
/// central estimate (the estimator publishes none for `bounded`). A
/// conversion that read the lower bound (440 528 634 tokens) gives a LARGER
/// cap; one that read the central estimate refuses the bounded class, and
/// with the upper bound in its place (413 223 140) still gives a larger cap;
/// one that dated rows by the org-wide `applied_at` gives a later
/// `valid_until`. Each alternative is computed here to show the pin binds.
#[test]
fn q26_a_served_calibration_converts_to_the_smallest_cap_with_the_upper_bound() {
    assert_eq!(ADVISORY_TOKEN_CLASSES, PLATFORM_TOKEN_CLASSES);
    assert_eq!(ADVISORY_COEFFICIENT_UNIT, PLATFORM_COEFFICIENT_UNIT);
    assert_eq!(ADVISORY_OVERHEAD_UNIT, PLATFORM_OVERHEAD_UNIT);
    assert_eq!(ADVISORY_TOKENS_PER_UNIT, 1_000_000.0);
    assert_eq!(AdvisoryWindow::FiveHour.slot(), "five_hour");
    assert_eq!(AdvisoryWindow::SevenDay.slot(), "seven_day");
    let body = served_body();
    let all = served_rows(&body);
    let drift = served_notices(&body);
    assert_eq!(all.len(), 12);
    assert_eq!(
        drift.len(),
        4,
        "B's candidate regime opening: one notice per class"
    );
    assert!(drift
        .iter()
        .all(|notice| notice.regime_id.as_deref() == Some(CANDIDATE_REGIME)));
    assert!(
        !served_drift_saturated(&body),
        "the served list is uncut: the conversions below read the body's word"
    );
    for row in &all {
        assert!(row.lower.is_some() && row.upper.is_some(), "{row:?}");
        assert!(
            row.overhead_upper.is_some()
                && row.overhead_unit.as_deref() == Some(ADVISORY_OVERHEAD_UNIT),
            "every served row carries its segment's overhead: {row:?}"
        );
        assert_eq!(
            row.estimate.is_some(),
            row.publication_state == "calibrated",
            "the estimator publishes a central estimate for calibrated only: {row:?}"
        );
    }
    // One org-wide apply time on every row, later than every row's own
    // computation: never the instant the conversion dates a row by.
    for result in body["results"].as_array().expect("results") {
        assert_eq!(
            utc_secs(
                result["provenance"]["fold"]["applied_at"]
                    .as_str()
                    .expect("applied_at")
            ),
            ORG_APPLIED_AT
        );
    }
    assert!(all
        .iter()
        .all(|row| row.computed_at_secs.expect("dated") < ORG_APPLIED_AT));

    let rows = rows_of(&all, ACCOUNT_A, AdvisoryWindow::FiveHour);
    assert_eq!(rows.len(), 4);
    let converted = convert(&rows, TOKEN_MIX, &drift).expect("A's served 5h rows convert");
    let cap = converted.cap_5h_tokens.expect("a 5h cap");
    assert!((cap - 4.0e8).abs() < 1e-3, "the upper-bound cap: {cap}");
    assert_eq!(converted.cap_7d_tokens, None, "one window per conversion");
    assert_eq!(
        converted.publication,
        AdvisoryPublication::Bounded,
        "one bounded class makes the estimate bounded"
    );
    assert_eq!(converted.regime, "base");
    assert_eq!(
        converted.estimator_version,
        "throttle.economics.interval-estimator.v1"
    );
    // The segment's own instant, 2026-10-26T09:00:00.25Z, fraction dropped.
    assert_eq!(converted.observed_at_secs, A_5H_COMPUTED);
    assert_eq!(converted.valid_until_secs, A_5H_COMPUTED + HORIZON_SECS);
    assert_eq!(converted.superseded_by, None);
    let by_applied =
        convert(&dated_by_applied_at(&rows), TOKEN_MIX, &drift).expect("the alternative converts");
    assert_eq!(by_applied.valid_until_secs, ORG_APPLIED_AT + HORIZON_SECS);
    assert!(
        by_applied.valid_until_secs > converted.valid_until_secs,
        "dated by applied_at, the estimate outlives its own horizon"
    );

    // `observed_at` is the NEWEST row read, `valid_until` the OLDEST + horizon.
    let mut later = rows.clone();
    later[3].computed_at_secs = Some(A_5H_COMPUTED + 1800);
    let spread = convert(&later, TOKEN_MIX, &drift).expect("one row later converts");
    assert_eq!(spread.observed_at_secs, A_5H_COMPUTED + 1800);
    assert_eq!(spread.valid_until_secs, A_5H_COMPUTED + HORIZON_SECS);

    let lower = convert(
        &with_upper_from(&rows, |row| row.lower.clone()),
        TOKEN_MIX,
        &drift,
    )
    .expect("the lower bounds convert")
    .cap_5h_tokens
    .expect("a cap");
    assert!((lower - 440_528_634.361_233_5).abs() < 1e-3, "{lower}");
    assert_eq!(
        convert(
            &with_upper_from(&rows, |row| row.estimate.clone()),
            TOKEN_MIX,
            &drift
        ),
        Err(AdvisoryRefusal::UnresolvedUpper("cache_read".into())),
        "the bounded class serves no central estimate"
    );
    let central = convert(
        &with_upper_from(&rows, |row| {
            row.estimate.clone().or_else(|| row.upper.clone())
        }),
        TOKEN_MIX,
        &drift,
    )
    .expect("the estimates, upper where none, convert")
    .cap_5h_tokens
    .expect("a cap");
    assert!((central - 413_223_140.495_867_8).abs() < 1e-3, "{central}");
    assert!(
        cap < central && central < lower,
        "{cap} < {central} < {lower}"
    );

    // A's 7d segment converts on its own window: Σ mix · upper = 0.2 × 0.044
    // + 0.7 × 0.0040 + 0.05 × 0.063 + 0.05 × 0.21 = 0.02525, plus 20 ×
    // 0.0001 for the 7d segment's own overhead.
    let seven = rows_of(&all, ACCOUNT_A, AdvisoryWindow::SevenDay);
    assert_eq!(seven.len(), 4);
    let weekly = convert_for(
        ACCOUNT_A,
        AdvisoryWindow::SevenDay,
        &seven,
        TOKEN_MIX,
        &drift,
    )
    .expect("A's 7d rows convert");
    assert_eq!(weekly.cap_5h_tokens, None);
    let weekly_cap = weekly.cap_7d_tokens.expect("a 7d cap");
    let expected = FULL_SCALE_PERCENT / (0.02525 + REQUESTS_PER_MTOK * A_7D_OVERHEAD) * 1_000_000.0;
    assert!((weekly_cap - expected).abs() < 1e-3, "{weekly_cap}");
    assert_eq!(weekly.observed_at_secs, A_7D_COMPUTED);

    // The converted estimate is what the router consumes, on its window only.
    let (accounts, state) = calibrated_pool();
    let usable = AdvisoryEstimate {
        observed_at_secs: now_secs() - 60,
        valid_until_secs: now_secs() + 3600,
        ..converted
    };
    assert!(state.attach_advisory_estimates(true, Arc::new(Table::default().with("beta", usable))));
    assert_eq!(pick(&accounts, &state).as_deref(), Some("beta"));
}

/// Every refusal leaves the account on the `CapEstimate` path: a row of
/// another window, another account or a cohort, mixed providers or models,
/// an undated row, a superseded row, a quarantined class (a drift notice the
/// row's regime does not explain, though the stale row itself is untouched),
/// an unknown upper bound (never read as zero), mixed regimes, mixed
/// estimator versions, a class that is not `calibrated` or `bounded`, a
/// foreign unit, a missing or duplicated class, an unknown class word, a mix
/// that is not shares of one, no full scale, no horizon, and an all-zero rate
/// (never free capacity). A class the mix does not carry is not read at all.
#[test]
fn q26_a_served_calibration_refuses_superseded_quarantined_unresolved_or_mixed_rows() {
    let body = served_body();
    let all = served_rows(&body);
    let rows = rows_of(&all, ACCOUNT_A, AdvisoryWindow::FiveHour);
    assert_eq!(rows[3].class, "output");
    let with = |index: usize, change: &dyn Fn(&mut ServedCoefficient)| {
        let mut changed = rows.clone();
        change(&mut changed[index]);
        changed
    };
    let output = |row: &mut ServedCoefficient| row.class = "output".into();
    let refused = |rows: &[ServedCoefficient]| convert(rows, TOKEN_MIX, &[]).expect_err("refused");

    // The join: the conversion's window and account, one provider and model.
    assert_eq!(
        convert_for(ACCOUNT_A, AdvisoryWindow::SevenDay, &rows, TOKEN_MIX, &[]),
        Err(AdvisoryRefusal::Window {
            class: "input".into(),
            window: "five_hour".into()
        }),
        "5h rows never become a 7d cap"
    );
    let both = all
        .iter()
        .filter(|row| row.window == "five_hour")
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(both.len(), 8);
    assert_eq!(
        convert(&both, TOKEN_MIX, &[]),
        Err(AdvisoryRefusal::Subject("input".into())),
        "B's rows handed over for A"
    );
    assert_eq!(
        convert_for(ACCOUNT_B, AdvisoryWindow::FiveHour, &rows, TOKEN_MIX, &[]),
        Err(AdvisoryRefusal::Subject("input".into())),
        "A's rows joined to B"
    );
    assert_eq!(
        refused(&with(2, &|row| row.account_ref = None)),
        AdvisoryRefusal::Subject("cache_write".into()),
        "a cohort row names no account"
    );
    assert_eq!(
        refused(&with(1, &|row| row.provider = "openai".into())),
        AdvisoryRefusal::SubjectConflict
    );
    assert_eq!(
        refused(&with(1, &|row| row.model = Some("model-b".into()))),
        AdvisoryRefusal::SubjectConflict
    );
    assert_eq!(
        refused(&with(3, &|row| row.computed_at_secs = None)),
        AdvisoryRefusal::Undated("output".into()),
        "an undated row is never dated by applied_at"
    );

    assert_eq!(
        refused(&with(3, &|row| row.superseded_by = Some("result-9".into()))),
        AdvisoryRefusal::Superseded("output".into())
    );
    let computed = rows[3].computed_at_secs.expect("dated");
    let other = Some(OTHER_REGIME);
    assert_eq!(
        convert(
            &rows,
            TOKEN_MIX,
            &[notice(AdvisoryWindow::FiveHour, "output", computed, other)]
        ),
        Err(AdvisoryRefusal::Quarantined("output".into())),
        "a regime opened at a base row's computation quarantines it"
    );
    assert!(
        convert(
            &rows,
            TOKEN_MIX,
            &[notice(
                AdvisoryWindow::FiveHour,
                "output",
                computed - 1,
                other
            )]
        )
        .is_ok(),
        "a notice older than the row is the regime it was computed in"
    );
    assert!(
        convert(
            &rows,
            TOKEN_MIX,
            &[notice(
                AdvisoryWindow::SevenDay,
                "output",
                computed + 60,
                other
            )]
        )
        .is_ok(),
        "another window's notice quarantines nothing here"
    );
    // SABOTAGE ARM (the per-row date): a drift detected 2026-10-26T12:00Z,
    // after A's 5h computation and before the org-wide applied_at, refuses
    // the row; keyed on applied_at, the same notice would pass it.
    let midday = [notice(
        AdvisoryWindow::FiveHour,
        "output",
        1_793_016_000,
        other,
    )];
    assert!(computed < midday[0].detected_at_secs && midday[0].detected_at_secs < ORG_APPLIED_AT);
    assert_eq!(
        convert(&rows, TOKEN_MIX, &midday),
        Err(AdvisoryRefusal::Quarantined("output".into()))
    );
    assert!(convert(&dated_by_applied_at(&rows), TOKEN_MIX, &midday).is_ok());

    assert_eq!(
        refused(&with(3, &|row| row.upper = None)),
        AdvisoryRefusal::UnresolvedUpper("output".into()),
        "an unknown bound is unresolved, never zero"
    );
    for text in ["", "NaN", "inf", "-0.5", "two"] {
        assert_eq!(
            refused(&with(3, &|row| row.upper = Some(text.into()))),
            AdvisoryRefusal::UnresolvedUpper("output".into()),
            "{text:?}"
        );
    }
    assert_eq!(
        refused(&with(0, &|row| row.regime_id = Some("candidate-1".into()))),
        AdvisoryRefusal::RegimeConflict
    );
    assert_eq!(
        refused(&with(0, &|row| row.estimator_version = "v0".into())),
        AdvisoryRefusal::EstimatorConflict
    );
    for publication in [
        "below_resolution",
        "unidentifiable",
        "contaminated",
        "unstable",
        "unsupported",
        "calibrated ",
    ] {
        assert_eq!(
            refused(&with(3, &|row| row.publication_state = publication.into())),
            AdvisoryRefusal::NotConsumable {
                class: "output".into(),
                publication: publication.into()
            }
        );
    }
    assert_eq!(
        refused(&with(3, &|row| row.unit = "percent_per_mtok".into())),
        AdvisoryRefusal::Unit("percent_per_mtok".into())
    );
    assert_eq!(
        refused(&with(0, &output)),
        AdvisoryRefusal::Coverage("output".into()),
        "two rows for one class"
    );
    assert_eq!(
        refused(&rows[..3]),
        AdvisoryRefusal::Coverage("output".into()),
        "a carried class without a row"
    );
    assert_eq!(
        refused(&with(3, &|row| row.class = "reasoning".into())),
        AdvisoryRefusal::UnknownClass("reasoning".into())
    );
    assert_eq!(
        convert(&rows, [0.2, 0.7, 0.05, 0.06], &[]),
        Err(AdvisoryRefusal::TokenMix)
    );
    assert_eq!(
        convert(&rows, [1.2, -0.2, 0.0, 0.0], &[]),
        Err(AdvisoryRefusal::TokenMix)
    );
    // An all-zero rate: every class upper AND the overhead upper zero.
    let zero = rows
        .iter()
        .cloned()
        .map(|row| ServedCoefficient {
            upper: Some("0".into()),
            overhead_upper: Some("0".into()),
            ..row
        })
        .collect::<Vec<_>>();
    assert_eq!(
        refused(&zero),
        AdvisoryRefusal::NoRate,
        "never free capacity"
    );
    let seven = rows_of(&all, ACCOUNT_A, AdvisoryWindow::SevenDay);
    let conversion = |full_scale: f64, horizon_secs: u64| {
        advisory_estimate_from_coefficients(&CoefficientConversion {
            window: AdvisoryWindow::SevenDay,
            account_ref: ACCOUNT_A,
            full_scale_meter_units: full_scale,
            token_mix: TOKEN_MIX,
            requests_per_mtok: REQUESTS_PER_MTOK,
            horizon_secs,
            coefficients: &seven,
            drift_notices: &[],
            drift_saturated: false,
        })
    };
    assert_eq!(
        conversion(0.0, HORIZON_SECS),
        Err(AdvisoryRefusal::FullScale)
    );
    assert_eq!(
        conversion(f64::NAN, HORIZON_SECS),
        Err(AdvisoryRefusal::FullScale)
    );
    assert_eq!(conversion(100.0, 0), Err(AdvisoryRefusal::Horizon));
    let seven_day = conversion(100.0, HORIZON_SECS).expect("A's 7d rows convert");
    assert_eq!(seven_day.cap_5h_tokens, None);
    assert!(seven_day.cap_7d_tokens.is_some());

    // A class with no share is not read: its superseded row refuses nothing.
    let unread = with(2, &|row| row.superseded_by = Some("result-9".into()));
    let estimate = convert(&unread, [0.2, 0.7, 0.0, 0.1], &[]).expect("cache_write unread");
    let rate: f64 = 0.2 * 0.35 + 0.7 * 0.03 + 0.1 * 1.68 + REQUESTS_PER_MTOK * A_5H_OVERHEAD;
    let expected = FULL_SCALE_PERCENT / rate * 1_000_000.0;
    let cap = estimate.cap_5h_tokens.expect("a cap");
    assert!((cap - expected).abs() < 1e-3, "{cap} vs {expected}");
}

/// The drift quarantine is keyed on the REGIME. The platform serves one
/// `drift[]` notice per candidate regime opening, window slot and token
/// class, stamped with the opening row's own computation and naming the
/// regime (`DRIFT_PAGE`), so:
/// * B's candidate-regime rows, handed over beside their OWN notices,
///   convert under the candidate regime — a rule keyed on the timestamp
///   alone (`detected >= computed`) would refuse the candidate regime itself,
///   forever, in every class that ever drifted;
/// * a later notice of ANOTHER regime (a later drift) quarantines a
///   candidate row, and so does one at the row's own second; a later notice
///   of its OWN regime (a carried-forward row) never does; a notice naming
///   no regime keeps the timestamp rule (strictly later quarantines);
/// * a base-regime row computed before a candidate regime was opened is
///   quarantined by that regime's notice, and stale and candidate rows
///   handed over together refuse.
///
/// Σ mix · upper for B = 0.2 × 0.42 + 0.7 × 0.05 + 0.05 × 0.57 + 0.05 × 1.98
/// = 0.2465, plus 20 attempts × B's overhead upper 0.003 = 0.06.
#[test]
fn q26_a_candidate_regime_converts_beside_its_own_drift_notices_and_quarantines_the_base_rows() {
    let body = served_body();
    let all = served_rows(&body);
    let drift = served_notices(&body);
    let candidate = rows_of(&all, ACCOUNT_B, AdvisoryWindow::FiveHour);
    assert_eq!(candidate.len(), 4);
    assert!(candidate
        .iter()
        .all(|row| row.regime_id.as_deref() == Some(CANDIDATE_REGIME)
            && row.computed_at_secs == Some(B_5H_COMPUTED)));
    assert!(drift
        .iter()
        .all(|notice| notice.window == "five_hour" && notice.detected_at_secs == B_5H_COMPUTED));
    let mut classes: Vec<&str> = drift.iter().map(|notice| notice.class.as_str()).collect();
    classes.sort_unstable();
    let mut expected_classes = ADVISORY_TOKEN_CLASSES.to_vec();
    expected_classes.sort_unstable();
    assert_eq!(classes, expected_classes, "one notice per candidate row");

    let converted = convert_for(
        ACCOUNT_B,
        AdvisoryWindow::FiveHour,
        &candidate,
        TOKEN_MIX,
        &drift,
    )
    .expect("the candidate regime converts beside its own notices");
    assert_eq!(converted.regime, CANDIDATE_REGIME);
    assert_eq!(converted.publication, AdvisoryPublication::Bounded);
    assert_eq!(converted.observed_at_secs, B_5H_COMPUTED);
    let cap = converted.cap_5h_tokens.expect("a 5h cap");
    let expected = FULL_SCALE_PERCENT / (0.2465 + REQUESTS_PER_MTOK * B_5H_OVERHEAD) * 1_000_000.0;
    assert!((cap - expected).abs() < 1e-3, "{cap} vs {expected}");

    // A later drift of any series in that window and class.
    for (detected, regime, quarantined) in [
        (B_5H_COMPUTED + 1, Some(OTHER_REGIME), true),
        (B_5H_COMPUTED, Some(OTHER_REGIME), true),
        (B_5H_COMPUTED + 1, Some(CANDIDATE_REGIME), false),
        (B_5H_COMPUTED + 1, None, true),
        (B_5H_COMPUTED, None, false),
    ] {
        let mut notices = drift.clone();
        notices.push(notice(AdvisoryWindow::FiveHour, "output", detected, regime));
        assert_eq!(
            convert_for(
                ACCOUNT_B,
                AdvisoryWindow::FiveHour,
                &candidate,
                TOKEN_MIX,
                &notices
            ) == Err(AdvisoryRefusal::Quarantined("output".into())),
            quarantined,
            "{regime:?} at {detected}"
        );
    }

    // B's base rows from before the quarantine: its own candidate notices
    // (computed after them) quarantine them.
    let stale = candidate
        .iter()
        .cloned()
        .map(|row| ServedCoefficient {
            regime_id: None,
            computed_at_secs: Some(B_5H_COMPUTED - 86_400),
            ..row
        })
        .collect::<Vec<_>>();
    assert_eq!(
        convert_for(
            ACCOUNT_B,
            AdvisoryWindow::FiveHour,
            &stale,
            TOKEN_MIX,
            &drift
        ),
        Err(AdvisoryRefusal::Quarantined("input".into()))
    );
    // A base row computed AFTER the notice (A's 5h, 09:00 against B's
    // 08:00 notices) is not quarantined: the first arm above converts it.
    assert!(convert(
        &rows_of(&all, ACCOUNT_A, AdvisoryWindow::FiveHour),
        TOKEN_MIX,
        &drift
    )
    .is_ok());
    // Stale and candidate rows handed over together refuse.
    let mut mixed = candidate.clone();
    mixed[0] = stale[0].clone();
    assert_eq!(
        convert_for(
            ACCOUNT_B,
            AdvisoryWindow::FiveHour,
            &mixed,
            TOKEN_MIX,
            &drift
        ),
        Err(AdvisoryRefusal::Quarantined("input".into()))
    );
    assert_eq!(
        convert_for(ACCOUNT_B, AdvisoryWindow::FiveHour, &mixed, TOKEN_MIX, &[]),
        Err(AdvisoryRefusal::RegimeConflict),
        "without the notices, still never blended"
    );
}

/// A drift list cut at the platform's page cap may have dropped the very
/// notice that quarantines a row. The platform serves at most fifty notices
/// (`api::DISTRIBUTION_MAX`; `DRIFT_PAGE` is read at fifty-one, newest
/// first) and says so with `drift_saturated`. Here fifty newer openings of
/// other series' 7d regimes fill the page, and the fifty-first, a 5h
/// `output` regime opened a minute after A's 5h computation, is cut: read
/// without the word, A's base rows convert to a stale-regime cap. A
/// saturated body — or one that omits the word — converts nothing, whatever
/// its rows and served notices; the existing `CapEstimate` policy decides.
///
/// SABOTAGE ARM: drop the `if input.drift_saturated` refusal from
/// `advisory_estimate_from_coefficients` — the served page converts A's 5h
/// rows, and the saturated arms below get a cap.
#[test]
fn q26_a_saturated_drift_list_refuses_every_conversion() {
    let mut body = served_body();
    assert!(!served_drift_saturated(&body), "the control body is uncut");
    let rows = served_rows(&body);
    let conversion =
        |account: &str, window: AdvisoryWindow, notices: &[ServedDriftNotice], saturated: bool| {
            advisory_estimate_from_coefficients(&CoefficientConversion {
                window,
                account_ref: account,
                full_scale_meter_units: FULL_SCALE_PERCENT,
                token_mix: TOKEN_MIX,
                requests_per_mtok: REQUESTS_PER_MTOK,
                horizon_secs: HORIZON_SECS,
                coefficients: &rows_of(&rows, account, window),
                drift_notices: notices,
                drift_saturated: saturated,
            })
        };

    // The page the platform would serve: fifty openings newer than the cut
    // one, every one in the 7d window, none quarantining A's 5h rows.
    let cut = notice(
        AdvisoryWindow::FiveHour,
        "output",
        A_5H_COMPUTED + 60,
        Some(OTHER_REGIME),
    );
    let page: Vec<ServedDriftNotice> = (0..50_u64)
        .map(|index| ServedDriftNotice {
            window: AdvisoryWindow::SevenDay.slot().into(),
            class: "input".into(),
            detected_at_secs: A_5H_COMPUTED + 3600 + index,
            regime_id: Some(format!("00000000-0000-4000-8000-{:012x}", 0xd00 + index)),
        })
        .collect();
    assert!(page
        .iter()
        .all(|served| served.detected_at_secs > cut.detected_at_secs));
    let whole: Vec<ServedDriftNotice> = page.iter().cloned().chain([cut.clone()]).collect();
    assert_eq!(
        conversion(ACCOUNT_A, AdvisoryWindow::FiveHour, &whole, false),
        Err(AdvisoryRefusal::Quarantined("output".into())),
        "the whole list quarantines A's 5h rows"
    );
    assert!(
        conversion(ACCOUNT_A, AdvisoryWindow::FiveHour, &page, false).is_ok(),
        "the cut page read as complete gives a stale-regime cap: the hazard the word closes"
    );
    assert_eq!(
        conversion(ACCOUNT_A, AdvisoryWindow::FiveHour, &page, true),
        Err(AdvisoryRefusal::DriftSaturated)
    );

    // The served body with its word flipped, then omitted: nothing converts,
    // in either window, for either account, whatever the notices.
    for flip in [Some(true), None] {
        match flip {
            Some(word) => body["drift_saturated"] = serde_json::Value::Bool(word),
            None => {
                body.as_object_mut()
                    .expect("a body")
                    .remove("drift_saturated");
            }
        }
        let saturated = served_drift_saturated(&body);
        assert!(saturated, "{flip:?}: never read as complete");
        let drift = served_notices(&body);
        for (account, window) in [
            (ACCOUNT_A, AdvisoryWindow::FiveHour),
            (ACCOUNT_A, AdvisoryWindow::SevenDay),
            (ACCOUNT_B, AdvisoryWindow::FiveHour),
        ] {
            assert!(
                conversion(account, window, &drift, false).is_ok(),
                "the control: {account} {window:?} converts over an uncut list"
            );
            for notices in [&drift[..], &[][..]] {
                assert_eq!(
                    conversion(account, window, notices, saturated),
                    Err(AdvisoryRefusal::DriftSaturated),
                    "{flip:?}: {account} {window:?}"
                );
            }
        }
    }
}

/// The quarantine ends with the next row computed after a regime OPENED,
/// not with the series' newest carried row. Every later consistent segment
/// of a drifted series carries its candidate regime forward
/// (`calibrate::prior_regime`); before the E8 review's round 3 the platform
/// served an `unexplained` notice for each carried row, and a base row was
/// refused by any notice at or after its computation. Once any series in
/// the organization drifted, every base account calibrated before that
/// series' newest pass was refused, on every pass, for as long as the
/// series lived. Now `DRIFT_PAGE` serves the opening only, naming its
/// regime, and the conversion keeps the earliest notice of each regime,
/// slot and class, so a document that still lists carried rows cannot
/// re-open a regime either.
///
/// SABOTAGE ARMS: drop the opening filter in
/// `advisory_estimate_from_coefficients` (every notice of the window kept) —
/// A's base rows beside B's carried-forward notices are quarantined; drop
/// the own-regime arm (`(Some(own), Some(opened)) if own == opened`) — B's
/// candidate rows beside their own opening are quarantined.
#[test]
fn q26_a_carried_forward_drift_notice_never_extends_the_quarantine() {
    let body = served_body();
    let all = served_rows(&body);
    let opening = served_notices(&body);
    let base = rows_of(&all, ACCOUNT_A, AdvisoryWindow::FiveHour);
    let candidate = rows_of(&all, ACCOUNT_B, AdvisoryWindow::FiveHour);
    assert!(opening
        .iter()
        .all(|served| served.detected_at_secs == B_5H_COMPUTED
            && served.regime_id.as_deref() == Some(CANDIDATE_REGIME)));
    assert!(base
        .iter()
        .all(|row| row.computed_at_secs == Some(A_5H_COMPUTED) && row.regime_id.is_none()));
    assert!(
        opening[0].detected_at_secs < base[0].computed_at_secs.expect("dated"),
        "B's regime opened before A's base rows were computed"
    );

    // B's series' next consistent pass, an hour after A's computation,
    // carries the candidate regime forward: one row per class, listed as a
    // pre-round-3 document listed them (every row a notice, newest first).
    let next_pass = A_5H_COMPUTED + 3600;
    let carried: Vec<ServedDriftNotice> = ADVISORY_TOKEN_CLASSES
        .iter()
        .map(|class| {
            notice(
                AdvisoryWindow::FiveHour,
                class,
                next_pass,
                Some(CANDIDATE_REGIME),
            )
        })
        .collect();
    let listed: Vec<ServedDriftNotice> = carried.iter().chain(&opening).cloned().collect();
    let beside_opening = convert(&base, TOKEN_MIX, &opening)
        .expect("A's base rows, computed after the opening, convert");
    let beside_carried = convert(&base, TOKEN_MIX, &listed)
        .expect("and still convert beside the carried-forward rows");
    assert_eq!(beside_carried, beside_opening);
    assert!(
        convert_for(
            ACCOUNT_B,
            AdvisoryWindow::FiveHour,
            &candidate,
            TOKEN_MIX,
            &listed
        )
        .is_ok(),
        "B's candidate rows convert beside their own opening and carried rows"
    );

    // Carried rows naming no regime cannot be told from openings: the
    // timestamp rule quarantines (conservative, never a wrong cap).
    let unnamed: Vec<ServedDriftNotice> = carried
        .iter()
        .map(|served| ServedDriftNotice {
            regime_id: None,
            ..served.clone()
        })
        .chain(opening.iter().cloned())
        .collect();
    assert_eq!(
        convert(&base, TOKEN_MIX, &unnamed),
        Err(AdvisoryRefusal::Quarantined("input".into()))
    );
    // Another regime opened at that pass is a drift: it quarantines.
    let drifted: Vec<ServedDriftNotice> = opening
        .iter()
        .cloned()
        .chain([notice(
            AdvisoryWindow::FiveHour,
            "cache_read",
            next_pass,
            Some(OTHER_REGIME),
        )])
        .collect();
    assert_eq!(
        convert(&base, TOKEN_MIX, &drifted),
        Err(AdvisoryRefusal::Quarantined("cache_read".into()))
    );
    // A base row computed BEFORE the opening stays quarantined by it.
    let stale: Vec<ServedCoefficient> = base
        .iter()
        .cloned()
        .map(|row| ServedCoefficient {
            computed_at_secs: Some(B_5H_COMPUTED - 60),
            ..row
        })
        .collect();
    assert_eq!(
        convert(&stale, TOKEN_MIX, &listed),
        Err(AdvisoryRefusal::Quarantined("input".into()))
    );
    // A regime whose opening falls before the request period is served at
    // its first row inside it (`DRIFT_PAGE`'s period-bounded probe): that
    // later instant stands as the opening and can only over-refuse.
    assert_eq!(
        convert(&base, TOKEN_MIX, &carried),
        Err(AdvisoryRefusal::Quarantined("input".into()))
    );
}

/// PRD §8's fitted model is `alpha + Σ X·beta + requests·overhead`, and PRD
/// §9's capacity expression charges the overhead per upstream attempt
/// (`remaining / (dot(beta, t) + r · overhead)`): "unknown overhead remains
/// uncertainty". Before the E8 review's round 4 the conversion read the four
/// class bounds only, so its cap folded the overhead as zero and overstated
/// capacity by the overhead's share — the direction that over-routes to an
/// account. Now the platform serves each result's `overhead` pair, and the
/// conversion charges its UPPER bound at the driver's request rate:
/// * A's served 5h rows give 100 / (0.2 + 20 × 0.0025) × 10^6 = 400 000 000
///   tokens, below the class-only 500 000 000, and a busier request rate
///   lowers the cap further;
/// * the overhead's lower bound is never read (a larger cap), and the
///   largest overhead among the rows read is charged;
/// * an unknown overhead — a served `unknown` bound, a document that serves
///   no `overhead`, or unparsable text — is refused
///   (`UnresolvedOverhead`), never charged as zero, and so is a foreign
///   overhead unit and a request rate that is not finite and positive;
/// * a class the mix does not carry is not read, overhead included.
///
/// SABOTAGE ARM: drop `rate += input.requests_per_mtok * overhead_upper`
/// from `advisory_estimate_from_coefficients` — A's cap is the class-only
/// 500 000 000 and this reds.
#[test]
fn q26_a_positive_served_overhead_lowers_the_cap_and_an_unknown_one_is_refused() {
    assert_eq!(ADVISORY_OVERHEAD_UNIT, PLATFORM_OVERHEAD_UNIT);
    let body = served_body();
    let all = served_rows(&body);
    let rows = rows_of(&all, ACCOUNT_A, AdvisoryWindow::FiveHour);
    assert_eq!(rows.len(), 4);
    assert!(rows
        .iter()
        .all(|row| row.overhead_upper.as_deref() == Some("0.0025")));
    let at_rate = |rows: &[ServedCoefficient], requests_per_mtok: f64| {
        advisory_estimate_from_coefficients(&CoefficientConversion {
            window: AdvisoryWindow::FiveHour,
            account_ref: ACCOUNT_A,
            full_scale_meter_units: FULL_SCALE_PERCENT,
            token_mix: TOKEN_MIX,
            requests_per_mtok,
            horizon_secs: HORIZON_SECS,
            coefficients: rows,
            drift_notices: &[],
            drift_saturated: false,
        })
    };
    let cap_of = |rows: &[ServedCoefficient], requests_per_mtok: f64| {
        at_rate(rows, requests_per_mtok)
            .expect("converts")
            .cap_5h_tokens
            .expect("a 5h cap")
    };

    let class_only = FULL_SCALE_PERCENT / 0.2 * 1_000_000.0;
    let charged = cap_of(&rows, REQUESTS_PER_MTOK);
    assert!(
        (charged - 4.0e8).abs() < 1e-3,
        "the overhead is charged: {charged}"
    );
    assert!(
        charged < class_only,
        "a positive overhead lowers the cap: {charged} vs the class-only {class_only}"
    );
    let busier = cap_of(&rows, 2.0 * REQUESTS_PER_MTOK);
    let expected = FULL_SCALE_PERCENT / (0.2 + 2.0 * REQUESTS_PER_MTOK * A_5H_OVERHEAD) * 1e6;
    assert!((busier - expected).abs() < 1e-3, "{busier} vs {expected}");
    assert!(busier < charged, "more attempts per token, a smaller cap");
    for rate in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        assert_eq!(
            at_rate(&rows, rate),
            Err(AdvisoryRefusal::RequestRate),
            "{rate}: a zero rate would fold the overhead away"
        );
    }

    // The overhead's LOWER bound, as served, would give a larger cap.
    let served_lower = body["results"]
        .as_array()
        .expect("results")
        .iter()
        .find(|row| row["subject"]["account_ref"] == ACCOUNT_A && row["window"] == "five_hour")
        .and_then(|row| row["overhead"]["lower"]["value"].as_str())
        .expect("A's 5h overhead lower bound");
    assert_eq!(served_lower, "0.0015");
    let by_lower = cap_of(
        &rows
            .iter()
            .cloned()
            .map(|row| ServedCoefficient {
                overhead_upper: Some(served_lower.into()),
                ..row
            })
            .collect::<Vec<_>>(),
        REQUESTS_PER_MTOK,
    );
    assert!(charged < by_lower, "{charged} < {by_lower}");
    // Rows of two segments: the largest overhead read is charged.
    let mut mixed = rows.clone();
    mixed[3].overhead_upper = Some("0.005".into());
    let largest = cap_of(&mixed, REQUESTS_PER_MTOK);
    let expected = FULL_SCALE_PERCENT / (0.2 + REQUESTS_PER_MTOK * 0.005) * 1e6;
    assert!((largest - expected).abs() < 1e-3, "{largest} vs {expected}");

    // Unknown is refused, never charged as zero.
    let with = |index: usize, change: &dyn Fn(&mut ServedCoefficient)| {
        let mut changed = rows.clone();
        change(&mut changed[index]);
        changed
    };
    assert_eq!(
        at_rate(
            &with(3, &|row| row.overhead_upper = None),
            REQUESTS_PER_MTOK
        ),
        Err(AdvisoryRefusal::UnresolvedOverhead("output".into()))
    );
    for text in ["", "NaN", "inf", "-0.001", "two"] {
        assert_eq!(
            at_rate(
                &with(1, &|row| row.overhead_upper = Some(text.into())),
                REQUESTS_PER_MTOK
            ),
            Err(AdvisoryRefusal::UnresolvedOverhead("cache_read".into())),
            "{text:?}"
        );
    }
    assert_eq!(
        at_rate(
            &with(3, &|row| row.overhead_unit =
                Some("meter_units_per_mtok".into())),
            REQUESTS_PER_MTOK
        ),
        Err(AdvisoryRefusal::Unit("meter_units_per_mtok".into()))
    );
    // On the wire: one row's overhead served `unknown`, then a document
    // that serves no `overhead` at all (written before round 4).
    let mut unpublished = body.clone();
    let a_rows = |body: &serde_json::Value| -> Vec<usize> {
        body["results"]
            .as_array()
            .expect("results")
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                row["subject"]["account_ref"] == ACCOUNT_A && row["window"] == "five_hour"
            })
            .map(|(index, _)| index)
            .collect()
    };
    let first = a_rows(&unpublished)[0];
    unpublished["results"][first]["overhead"]["upper"] = serde_json::json!({
        "unit": PLATFORM_OVERHEAD_UNIT,
        "state": "unknown",
        "reason": "not_published"
    });
    assert_eq!(
        at_rate(
            &rows_of(
                &served_rows(&unpublished),
                ACCOUNT_A,
                AdvisoryWindow::FiveHour
            ),
            REQUESTS_PER_MTOK
        ),
        Err(AdvisoryRefusal::UnresolvedOverhead("input".into())),
        "a served unknown overhead"
    );
    let mut unserved = body.clone();
    for index in a_rows(&unserved) {
        unserved["results"][index]
            .as_object_mut()
            .expect("a result")
            .remove("overhead");
    }
    assert_eq!(
        at_rate(
            &rows_of(&served_rows(&unserved), ACCOUNT_A, AdvisoryWindow::FiveHour),
            REQUESTS_PER_MTOK
        ),
        Err(AdvisoryRefusal::UnresolvedOverhead("input".into())),
        "a document that serves no overhead"
    );

    // A class with no share is not read, its overhead included.
    let unread = with(2, &|row| row.overhead_upper = None);
    assert!(advisory_estimate_from_coefficients(&CoefficientConversion {
        window: AdvisoryWindow::FiveHour,
        account_ref: ACCOUNT_A,
        full_scale_meter_units: FULL_SCALE_PERCENT,
        token_mix: [0.2, 0.7, 0.0, 0.1],
        requests_per_mtok: REQUESTS_PER_MTOK,
        horizon_secs: HORIZON_SECS,
        coefficients: &unread,
        drift_notices: &[],
        drift_saturated: false,
    })
    .is_ok());
}

/// A platform regime belongs to a SERIES (account, meter, window slot):
/// `calibrate::prior_regime` reads the prior regime per slot, so once an
/// account's 5h series drifts its 5h results carry a candidate `regime_id`
/// while its 7d results stay `base`, and the two never share a regime
/// again. Before the E8 review's round 4 `resolve_advisory_caps` compared
/// every estimate's regime with the first's across windows, so such an
/// account fell back on BOTH windows, forever; and a 7d estimate (7d
/// segments close weekly) going stale sank a fresh 5h one. Here A's 5h
/// series has drifted (the fixture's candidate-regime 5h rows, as A's,
/// beside their own opening) and A's base 7d rows convert beside it: both
/// caps are consumed. A stale 7d estimate leaves the 5h one consumed. Two 5h
/// estimates under different regimes still fall the 5h window back, and
/// only it.
///
/// SABOTAGE ARM: the account-level rule in `resolve_advisory_caps` (any
/// estimate's regime unlike the first's → `None`) — the drifted account
/// resolves to `None`, the pick stays `alpha`, and this reds.
#[test]
fn q26_an_accounts_drifted_5h_series_beside_its_base_7d_series_is_consumed_on_both_windows() {
    let body = served_body();
    let all = served_rows(&body);
    let drift = served_notices(&body);
    let drifted: Vec<ServedCoefficient> = rows_of(&all, ACCOUNT_B, AdvisoryWindow::FiveHour)
        .into_iter()
        .map(|row| ServedCoefficient {
            account_ref: Some(ACCOUNT_A.into()),
            ..row
        })
        .collect();
    let five = convert_for(
        ACCOUNT_A,
        AdvisoryWindow::FiveHour,
        &drifted,
        TOKEN_MIX,
        &drift,
    )
    .expect("A's drifted 5h series converts beside its own opening");
    let seven = convert_for(
        ACCOUNT_A,
        AdvisoryWindow::SevenDay,
        &rows_of(&all, ACCOUNT_A, AdvisoryWindow::SevenDay),
        TOKEN_MIX,
        &drift,
    )
    .expect("A's base 7d series converts");
    assert_eq!(five.regime, CANDIDATE_REGIME);
    assert_eq!(seven.regime, "base");
    let now = now_secs();
    let fresh = |estimate: AdvisoryEstimate| AdvisoryEstimate {
        observed_at_secs: now - 60,
        valid_until_secs: now + 3600,
        ..estimate
    };
    let (five, seven) = (fresh(five), fresh(seven));
    let both = AdvisoryCaps {
        cap_5h: five.cap_5h_tokens,
        cap_7d: seven.cap_7d_tokens,
    };
    assert!(both.cap_5h.is_some() && both.cap_7d.is_some());
    assert_eq!(
        resolve_advisory_caps(&[five.clone(), seven.clone()], now),
        Some(both),
        "two series, two regimes: both windows consumed"
    );

    // Through the store: the drifted account's 5h cap moves the pick.
    let (accounts, state) = calibrated_pool();
    let source = Table::default()
        .with("beta", five.clone())
        .with("beta", seven.clone());
    assert!(state.attach_advisory_estimates(true, Arc::new(source)));
    assert_eq!(pick(&accounts, &state).as_deref(), Some("beta"));

    // A stale 7d estimate falls the 7d window back, never the 5h one.
    let stale_seven = AdvisoryEstimate {
        valid_until_secs: now - 1,
        ..seven.clone()
    };
    assert_eq!(
        resolve_advisory_caps(&[five.clone(), stale_seven.clone()], now),
        Some(AdvisoryCaps {
            cap_5h: both.cap_5h,
            cap_7d: None,
        })
    );
    let (accounts, state) = calibrated_pool();
    let source = Table::default()
        .with("beta", stale_seven)
        .with("beta", five.clone());
    assert!(state.attach_advisory_estimates(true, Arc::new(source)));
    assert_eq!(pick(&accounts, &state).as_deref(), Some("beta"));

    // Within the 5h window the conflict still binds: A's base 5h estimate
    // beside its drifted one falls the 5h window back, and only it.
    let base_five = fresh(
        convert(
            &rows_of(&all, ACCOUNT_A, AdvisoryWindow::FiveHour),
            TOKEN_MIX,
            &drift,
        )
        .expect("A's base 5h rows convert"),
    );
    assert_eq!(base_five.regime, "base");
    assert_eq!(
        resolve_advisory_caps(&[five.clone(), base_five.clone(), seven.clone()], now),
        Some(AdvisoryCaps {
            cap_5h: None,
            cap_7d: both.cap_7d,
        })
    );
    let (accounts, state) = calibrated_pool();
    let source = Table::default()
        .with("beta", five)
        .with("beta", base_five)
        .with("beta", seven);
    assert!(state.attach_advisory_estimates(true, Arc::new(source)));
    assert_eq!(
        pick(&accounts, &state),
        pre_e8_pick(),
        "the 5h conflict falls the 5h cap back to the EWMA cap"
    );
}
