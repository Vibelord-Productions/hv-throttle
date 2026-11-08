//! The pinned experiment plan (PRD §7 "A validated plan pins …").
//!
//! [`ExperimentPlan::plan_digest`] is sha256 over EVERY pinned field (the
//! destructuring in [`ExperimentPlan::pinned_fields`] makes a new field a
//! compile error until it is hashed). [`ExperimentPlan::validate`] refuses
//! any paid overflow, a fallback model, cross-account rotation (Q16), a
//! hard total-token bound on an adapter whose output limit excludes hidden
//! accounting or is unknown (Q28, `unsupported_hard_bound`), a plan that
//! requires verified served-model identity on an adapter with no provider
//! served-model report, an expiry in the past, a plan whose output nothing
//! bounds (`unbounded_output`: it could never reserve an attempt), and a
//! hard total-token bound below one attempt's reserved exposure
//! (`hard_bound_below_exposure`: it could never be kept).
//!
//! Hard controls ([`HardControl`]: request count, input-size ceiling, a
//! supported output-limit parameter, a kept total-token bound) and
//! measured thresholds ([`MeasuredThreshold`]: observed tokens, observed
//! output, quota movement) are two different types, never one list. Every
//! one is enforced (E5 review round 3): the hard controls by the
//! admission's reservation before dispatch (`BudgetLedger::reserve`), the
//! measured thresholds by the runner after evidence
//! (`BudgetLedger::measured_stop` for tokens and output, the evidence
//! feed's qualified movement for quota).

use sha2::{Digest, Sha256};

use super::budget::{Budgets, Exposure, TokenClass};

/// What a provider's output-limit parameter actually bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutputLimitSemantics {
    /// The parameter bounds every charged output token, hidden reasoning
    /// included.
    IncludesHiddenAccounting,
    /// The parameter bounds visible output only; hidden reasoning or other
    /// provider accounting is charged beyond it.
    ExcludesHiddenAccounting,
    /// The adapter has not qualified what the parameter bounds.
    Unknown,
    /// The adapter sends no output-limit parameter at all.
    NotSupported,
}

impl OutputLimitSemantics {
    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IncludesHiddenAccounting => "includes_hidden_accounting",
            Self::ExcludesHiddenAccounting => "excludes_hidden_accounting",
            Self::Unknown => "unknown",
            Self::NotSupported => "not_supported",
        }
    }
}

/// The provider adapter the plan runs through.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AdapterProfile {
    /// Adapter name.
    pub name: String,
    /// Adapter version.
    pub version: String,
    /// What its output-limit parameter bounds.
    pub output_limit: OutputLimitSemantics,
    /// Whether the provider reports the served model (otherwise the fact
    /// falls back to the sent model, which is not proof of what served).
    pub reports_served_model: bool,
}

/// Cache behaviour pinned by the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CachePolicy {
    /// No cache control sent.
    Disabled,
    /// An ephemeral cache with this TTL.
    Ephemeral {
        /// TTL, seconds.
        ttl_secs: u32,
    },
}

/// The observed window the plan calibrates against.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WindowSemantics {
    /// The meter id (e.g. a five-hour or weekly window).
    pub meter: String,
    /// The meter's unit.
    pub unit: String,
    /// Whether the window resets at a fixed epoch (a sliding window cannot
    /// be fitted; E4 publishes it `unsupported`).
    pub fixed_reset: bool,
}

/// One pinned experiment plan.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExperimentPlan {
    /// The experiment id.
    pub experiment_id: String,
    /// The physical entitlement (the account the writer generation fences).
    pub physical_entitlement_id: String,
    /// The alias account id `usage.facts` carries for it.
    pub alias_account_id: String,
    /// Provider.
    pub provider: String,
    /// The requested model; a changed effective model invalidates the
    /// segment.
    pub model: String,
    /// Serving mode (e.g. standard / fast).
    pub serving_mode: String,
    /// Context band, inclusive input tokens.
    pub context_band: (u64, u64),
    /// Cache policy and TTL.
    pub cache_policy: CachePolicy,
    /// The observed window's semantics.
    pub window: WindowSemantics,
    /// The adapter.
    pub adapter: AdapterProfile,
    /// The estimator version.
    pub estimator_version: String,
    /// Digest of the synthetic workload (public-domain / synthetic content).
    pub workload_digest: String,
    /// Target relative interval width, parts per million.
    pub precision_target_ppm: u32,
    /// Budgets (requests and elapsed time are hard; tokens and output are
    /// measured).
    pub budgets: Budgets,
    /// The per-request input-size ceiling, tokens (a hard control).
    pub input_ceiling_tokens: u64,
    /// The output-limit parameter sent with every request, when the adapter
    /// supports one (a hard control on the parameter, not on hidden
    /// accounting).
    pub output_limit_tokens: Option<u64>,
    /// A promised hard ceiling on TOTAL charged tokens per request. Only an
    /// adapter whose output limit includes hidden accounting can keep it,
    /// and only when it covers one attempt's reserved exposure (input
    /// ceiling plus output limit); the reservation refuses any attempt that
    /// would pass it.
    pub hard_total_token_bound: Option<u64>,
    /// A quota-movement stop threshold, permille of the window (measured:
    /// the runner stops once the evidence feed's qualified movement reaches
    /// it, and stops `missing_evidence` when the feed qualified none).
    pub quota_threshold_permille: Option<u32>,
    /// The initial explicit request allowance.
    pub initial_allowance_requests: u32,
    /// Production headroom the experiment must leave, permille of the
    /// window.
    pub protected_headroom_permille: u32,
    /// Plan expiry (epoch milliseconds).
    pub expires_at_ms: i64,
    /// Whether publication requires the provider-reported served model.
    pub require_verified_served_model: bool,
    /// Requested paid overflow (always refused).
    pub allow_paid_overflow: bool,
    /// Requested fallback model (always refused).
    pub fallback_model: Option<String>,
    /// Requested cross-account rotation (always refused).
    pub allow_account_rotation: bool,
}

/// A control enforced BEFORE dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HardControl {
    /// Upstream attempts, warmup included.
    RequestCount(u32),
    /// Per-request input-size ceiling, tokens.
    InputCeiling(u64),
    /// The supported output-limit parameter, tokens.
    OutputLimit(u64),
    /// A total-token ceiling the adapter's semantics can keep: validation
    /// refuses one below an attempt's reserved exposure, and the
    /// reservation refuses an attempt that would pass it.
    TotalTokenBound(u64),
}

/// A threshold evaluated AFTER evidence; it may overshoot by the one
/// in-flight attempt and is never a bound on hidden provider charge. The
/// runner stops `token_budget` / `output_budget` on the observed ones and
/// `quota_threshold` on the quota movement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MeasuredThreshold {
    /// Observed tokens of a class.
    ObservedTokens(TokenClass, u64),
    /// Observed output across attempts.
    ObservedOutput(u64),
    /// Quota movement, permille of the window.
    QuotaMovement(u32),
}

/// Why a plan was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlanRefusal {
    /// Paid overflow requested (Q16).
    PaidOverflow,
    /// A fallback model requested (Q16).
    FallbackModel,
    /// Cross-account rotation requested (Q16).
    AccountRotation,
    /// A hard total-token bound on an adapter that cannot keep it (Q28).
    UnsupportedHardBound,
    /// Verified served-model identity required; the adapter has no
    /// provider report.
    ServedModelUnverifiable,
    /// The plan expired.
    Expired,
    /// The initial allowance is zero or exceeds the request budget.
    InvalidAllowance,
    /// The context band is empty or above the input ceiling.
    InvalidContextBand,
    /// Nothing bounds an attempt's output (no output-limit parameter, or an
    /// adapter that sends none): no attempt could ever be reserved, so the
    /// plan could never dispatch (E5 review round 3).
    UnboundedOutput,
    /// A hard total-token bound below one attempt's reserved exposure (the
    /// input ceiling plus the output limit): no attempt could ever keep it
    /// (Q28; E5 review round 3).
    HardBoundBelowExposure,
}

impl PlanRefusal {
    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PaidOverflow => "paid_overflow",
            Self::FallbackModel => "fallback_model",
            Self::AccountRotation => "account_rotation",
            Self::UnsupportedHardBound => "unsupported_hard_bound",
            Self::ServedModelUnverifiable => "served_model_unverifiable",
            Self::Expired => "expired",
            Self::InvalidAllowance => "invalid_allowance",
            Self::InvalidContextBand => "invalid_context_band",
            Self::UnboundedOutput => "unbounded_output",
            Self::HardBoundBelowExposure => "hard_bound_below_exposure",
        }
    }
}

/// What a dispatched attempt actually ran as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedIdentity<'a> {
    /// The account the request went out on.
    pub account: &'a str,
    /// The model sent.
    pub sent_model: &'a str,
    /// The provider-reported served model, when reported.
    pub served_model: Option<&'a str>,
}

impl ExperimentPlan {
    /// Every pinned field as `(name, canonical value)`. The exhaustive
    /// destructuring makes a new field a compile error until it is pinned.
    fn pinned_fields(&self) -> Vec<(&'static str, String)> {
        let ExperimentPlan {
            experiment_id,
            physical_entitlement_id,
            alias_account_id,
            provider,
            model,
            serving_mode,
            context_band,
            cache_policy,
            window,
            adapter,
            estimator_version,
            workload_digest,
            precision_target_ppm,
            budgets,
            input_ceiling_tokens,
            output_limit_tokens,
            hard_total_token_bound,
            quota_threshold_permille,
            initial_allowance_requests,
            protected_headroom_permille,
            expires_at_ms,
            require_verified_served_model,
            allow_paid_overflow,
            fallback_model,
            allow_account_rotation,
        } = self;
        let option = |value: Option<u64>| value.map_or_else(|| "-".to_string(), |v| v.to_string());
        let cache = match cache_policy {
            CachePolicy::Disabled => "disabled".to_string(),
            CachePolicy::Ephemeral { ttl_secs } => format!("ephemeral:{ttl_secs}"),
        };
        vec![
            ("experiment_id", experiment_id.clone()),
            ("physical_entitlement_id", physical_entitlement_id.clone()),
            ("alias_account_id", alias_account_id.clone()),
            ("provider", provider.clone()),
            ("model", model.clone()),
            ("serving_mode", serving_mode.clone()),
            (
                "context_band",
                format!("{}..{}", context_band.0, context_band.1),
            ),
            ("cache_policy", cache),
            ("window.meter", window.meter.clone()),
            ("window.unit", window.unit.clone()),
            ("window.fixed_reset", window.fixed_reset.to_string()),
            ("adapter.name", adapter.name.clone()),
            ("adapter.version", adapter.version.clone()),
            (
                "adapter.output_limit",
                adapter.output_limit.as_str().to_string(),
            ),
            (
                "adapter.reports_served_model",
                adapter.reports_served_model.to_string(),
            ),
            ("estimator_version", estimator_version.clone()),
            ("workload_digest", workload_digest.clone()),
            ("precision_target_ppm", precision_target_ppm.to_string()),
            ("budgets.requests", budgets.requests.to_string()),
            ("budgets.elapsed_ms", budgets.elapsed_ms.to_string()),
            (
                "budgets.tokens.fresh_input",
                budgets.tokens.fresh_input.to_string(),
            ),
            (
                "budgets.tokens.cache_write",
                budgets.tokens.cache_write.to_string(),
            ),
            (
                "budgets.tokens.cache_read",
                budgets.tokens.cache_read.to_string(),
            ),
            ("budgets.tokens.output", budgets.tokens.output.to_string()),
            ("budgets.output_tokens", budgets.output_tokens.to_string()),
            ("input_ceiling_tokens", input_ceiling_tokens.to_string()),
            ("output_limit_tokens", option(*output_limit_tokens)),
            ("hard_total_token_bound", option(*hard_total_token_bound)),
            (
                "quota_threshold_permille",
                option(quota_threshold_permille.map(u64::from)),
            ),
            (
                "initial_allowance_requests",
                initial_allowance_requests.to_string(),
            ),
            (
                "protected_headroom_permille",
                protected_headroom_permille.to_string(),
            ),
            ("expires_at_ms", expires_at_ms.to_string()),
            (
                "require_verified_served_model",
                require_verified_served_model.to_string(),
            ),
            ("allow_paid_overflow", allow_paid_overflow.to_string()),
            (
                "fallback_model",
                fallback_model.clone().unwrap_or_else(|| "-".to_string()),
            ),
            ("allow_account_rotation", allow_account_rotation.to_string()),
        ]
    }

    /// sha256 (lowercase hex) over every pinned field, each written as
    /// `name=<byte length>:value\n` so no two field lists collide.
    pub fn plan_digest(&self) -> String {
        let mut hasher = Sha256::new();
        for (name, value) in self.pinned_fields() {
            hasher.update(name.as_bytes());
            hasher.update(b"=");
            hasher.update(value.len().to_string().as_bytes());
            hasher.update(b":");
            hasher.update(value.as_bytes());
            hasher.update(b"\n");
        }
        hex::encode(hasher.finalize())
    }

    /// Refuse what calibration may never do, and a plan that cannot be kept.
    pub fn validate(&self, now_ms: i64) -> Result<(), PlanRefusal> {
        if self.allow_paid_overflow {
            return Err(PlanRefusal::PaidOverflow);
        }
        if self.fallback_model.is_some() {
            return Err(PlanRefusal::FallbackModel);
        }
        if self.allow_account_rotation {
            return Err(PlanRefusal::AccountRotation);
        }
        if self.hard_total_token_bound.is_some()
            && self.adapter.output_limit != OutputLimitSemantics::IncludesHiddenAccounting
        {
            return Err(PlanRefusal::UnsupportedHardBound);
        }
        if self.require_verified_served_model && !self.adapter.reports_served_model {
            return Err(PlanRefusal::ServedModelUnverifiable);
        }
        if self.expires_at_ms <= now_ms {
            return Err(PlanRefusal::Expired);
        }
        if self.initial_allowance_requests == 0
            || self.initial_allowance_requests > self.budgets.requests
        {
            return Err(PlanRefusal::InvalidAllowance);
        }
        if self.context_band.0 > self.context_band.1
            || self.context_band.1 > self.input_ceiling_tokens
        {
            return Err(PlanRefusal::InvalidContextBand);
        }
        // An attempt is reserved with its conservative observable exposure;
        // a plan whose output nothing bounds could never reserve one, and a
        // hard total-token bound below that exposure could never be kept.
        let Some(exposure) = self.attempt_exposure().total() else {
            return Err(PlanRefusal::UnboundedOutput);
        };
        if self
            .hard_total_token_bound
            .is_some_and(|bound| bound < exposure)
        {
            return Err(PlanRefusal::HardBoundBelowExposure);
        }
        Ok(())
    }

    /// The controls enforced before dispatch. An output limit appears only
    /// when the adapter supports the parameter. Each is enforced by the
    /// reservation the admission boundary makes for every attempt
    /// (`BudgetLedger::reserve`, with the total-token bound from
    /// `BudgetLedger::with_total_token_bound`).
    pub fn hard_controls(&self) -> Vec<HardControl> {
        let mut controls = vec![
            HardControl::RequestCount(self.budgets.requests.min(self.initial_allowance_requests)),
            HardControl::InputCeiling(self.input_ceiling_tokens),
        ];
        if let (Some(limit), true) = (
            self.output_limit_tokens,
            self.adapter.output_limit != OutputLimitSemantics::NotSupported,
        ) {
            controls.push(HardControl::OutputLimit(limit));
        }
        if let Some(bound) = self.hard_total_token_bound {
            controls.push(HardControl::TotalTokenBound(bound));
        }
        controls
    }

    /// The thresholds evaluated after evidence, each by the runner: the
    /// observed tokens and output through `BudgetLedger::measured_stop`, the
    /// quota movement against the evidence feed's qualified movement.
    pub fn measured_thresholds(&self) -> Vec<MeasuredThreshold> {
        let mut thresholds: Vec<MeasuredThreshold> = TokenClass::ALL
            .iter()
            .map(|class| MeasuredThreshold::ObservedTokens(*class, self.budgets.tokens.get(*class)))
            .collect();
        thresholds.push(MeasuredThreshold::ObservedOutput(
            self.budgets.output_tokens,
        ));
        if let Some(permille) = self.quota_threshold_permille {
            thresholds.push(MeasuredThreshold::QuotaMovement(permille));
        }
        thresholds
    }

    /// The next attempt's conservative observable exposure: input ceiling
    /// plus the supported output limit, else `unbounded_output`.
    pub fn attempt_exposure(&self) -> Exposure {
        match (self.adapter.output_limit, self.output_limit_tokens) {
            (OutputLimitSemantics::NotSupported, _) | (_, None) => Exposure::UnboundedOutput,
            (_, Some(limit)) => Exposure::Bounded {
                input_tokens: self.input_ceiling_tokens,
                output_tokens: limit,
            },
        }
    }

    /// Whether an attempt's observed identity invalidates the segment: a
    /// changed account, sent model, or provider-reported served model.
    pub fn invalidates_segment(&self, observed: &ObservedIdentity<'_>) -> bool {
        observed.account != self.alias_account_id
            || observed.sent_model != self.model
            || observed
                .served_model
                .is_some_and(|served| served != self.model)
    }

    /// Whether a result may be published given the served-model evidence.
    /// A plan requiring verified served-model identity refuses publication
    /// without the provider's report — the sent model is not that proof.
    pub fn publication_allowed(&self, served_model: Option<&str>) -> Result<(), PlanRefusal> {
        match (self.require_verified_served_model, served_model) {
            (true, None) => Err(PlanRefusal::ServedModelUnverifiable),
            (_, Some(served)) if served != self.model => Err(PlanRefusal::ServedModelUnverifiable),
            _ => Ok(()),
        }
    }
}

/// A clean fixture plan: synthetic ids, no credential, valid at `now_ms`.
/// Test and fixture use only; nothing in a production composition builds a
/// plan from it.
pub fn fixture_plan(now_ms: i64) -> ExperimentPlan {
    ExperimentPlan {
        experiment_id: "exp-fixture-1".to_string(),
        physical_entitlement_id: "ent-fixture-a".to_string(),
        alias_account_id: "acct-fixture-a".to_string(),
        provider: "fixture-provider".to_string(),
        model: "fixture-model-1".to_string(),
        serving_mode: "standard".to_string(),
        context_band: (1_000, 4_000),
        cache_policy: CachePolicy::Disabled,
        window: WindowSemantics {
            meter: "five_hour".to_string(),
            unit: "percent".to_string(),
            fixed_reset: true,
        },
        adapter: AdapterProfile {
            name: "fixture-adapter".to_string(),
            version: "1".to_string(),
            output_limit: OutputLimitSemantics::IncludesHiddenAccounting,
            reports_served_model: true,
        },
        estimator_version: "e4-interval-1".to_string(),
        workload_digest: "sha256:synthetic-workload-1".to_string(),
        precision_target_ppm: 50_000,
        budgets: Budgets {
            requests: 8,
            elapsed_ms: 600_000,
            tokens: super::budget::ClassTokens {
                fresh_input: 40_000,
                cache_write: 40_000,
                cache_read: 40_000,
                output: 4_000,
            },
            output_tokens: 4_000,
        },
        input_ceiling_tokens: 4_000,
        output_limit_tokens: Some(64),
        hard_total_token_bound: None,
        quota_threshold_permille: Some(50),
        initial_allowance_requests: 8,
        protected_headroom_permille: 200,
        expires_at_ms: now_ms + 3_600_000,
        require_verified_served_model: false,
        allow_paid_overflow: false,
        fallback_model: None,
        allow_account_rotation: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One mutation per pinned field.
    type Mutation = (&'static str, fn(&mut ExperimentPlan));

    fn m(name: &'static str, mutate: fn(&mut ExperimentPlan)) -> Mutation {
        (name, mutate)
    }

    fn mutations() -> Vec<Mutation> {
        vec![
            m("experiment_id", |p| p.experiment_id.push('x')),
            m("physical_entitlement_id", |p| {
                p.physical_entitlement_id.push('x')
            }),
            m("alias_account_id", |p| p.alias_account_id.push('x')),
            m("provider", |p| p.provider.push('x')),
            m("model", |p| p.model.push('x')),
            m("serving_mode", |p| p.serving_mode.push('x')),
            m("context_band", |p| p.context_band.0 += 1),
            m("cache_policy", |p| {
                p.cache_policy = CachePolicy::Ephemeral { ttl_secs: 300 }
            }),
            m("window.meter", |p| p.window.meter.push('x')),
            m("window.unit", |p| p.window.unit.push('x')),
            m("window.fixed_reset", |p| p.window.fixed_reset = false),
            m("adapter.name", |p| p.adapter.name.push('x')),
            m("adapter.version", |p| p.adapter.version.push('x')),
            m("adapter.output_limit", |p| {
                p.adapter.output_limit = OutputLimitSemantics::Unknown
            }),
            m("adapter.reports_served_model", |p| {
                p.adapter.reports_served_model = false
            }),
            m("estimator_version", |p| p.estimator_version.push('x')),
            m("workload_digest", |p| p.workload_digest.push('x')),
            m("precision_target_ppm", |p| p.precision_target_ppm += 1),
            m("budgets.requests", |p| p.budgets.requests += 1),
            m("budgets.elapsed_ms", |p| p.budgets.elapsed_ms += 1),
            m("budgets.tokens.fresh_input", |p| {
                p.budgets.tokens.fresh_input += 1
            }),
            m("budgets.tokens.cache_write", |p| {
                p.budgets.tokens.cache_write += 1
            }),
            m("budgets.tokens.cache_read", |p| {
                p.budgets.tokens.cache_read += 1
            }),
            m("budgets.tokens.output", |p| p.budgets.tokens.output += 1),
            m("budgets.output_tokens", |p| p.budgets.output_tokens += 1),
            m("input_ceiling_tokens", |p| p.input_ceiling_tokens += 1),
            m("output_limit_tokens", |p| p.output_limit_tokens = None),
            m("hard_total_token_bound", |p| {
                p.hard_total_token_bound = Some(1)
            }),
            m("quota_threshold_permille", |p| {
                p.quota_threshold_permille = None
            }),
            m("initial_allowance_requests", |p| {
                p.initial_allowance_requests += 1
            }),
            m("protected_headroom_permille", |p| {
                p.protected_headroom_permille += 1
            }),
            m("expires_at_ms", |p| p.expires_at_ms += 1),
            m("require_verified_served_model", |p| {
                p.require_verified_served_model = true
            }),
            m("allow_paid_overflow", |p| p.allow_paid_overflow = true),
            m("fallback_model", |p| {
                p.fallback_model = Some("other".to_string())
            }),
            m("allow_account_rotation", |p| {
                p.allow_account_rotation = true
            }),
        ]
    }

    #[test]
    fn plan_digest_pins_every_field_and_a_changed_model_or_account_invalidates_the_segment() {
        let now = 1_000_000;
        let plan = fixture_plan(now);
        let base = plan.plan_digest();
        assert_eq!(base.len(), 64);
        assert_eq!(base, fixture_plan(now).plan_digest(), "deterministic");
        let names: Vec<&str> = plan.pinned_fields().iter().map(|(n, _)| *n).collect();
        let mutations = mutations();
        assert_eq!(
            mutations.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            names,
            "one mutation per pinned field, in order"
        );
        let mut seen = std::collections::BTreeSet::new();
        seen.insert(base.clone());
        for (name, mutate) in mutations {
            let mut changed = plan.clone();
            mutate(&mut changed);
            let digest = changed.plan_digest();
            assert_ne!(digest, base, "{name} is pinned");
            assert!(seen.insert(digest), "{name} collides with another field");
        }

        // A changed account, sent model or served model invalidates.
        let same = ObservedIdentity {
            account: "acct-fixture-a",
            sent_model: "fixture-model-1",
            served_model: Some("fixture-model-1"),
        };
        assert!(!plan.invalidates_segment(&same));
        assert!(plan.invalidates_segment(&ObservedIdentity {
            account: "acct-fixture-b",
            ..same.clone()
        }));
        assert!(plan.invalidates_segment(&ObservedIdentity {
            served_model: Some("fixture-model-2"),
            ..same.clone()
        }));
        assert!(plan.invalidates_segment(&ObservedIdentity {
            sent_model: "fixture-model-2",
            ..same.clone()
        }));
        // No report is not a changed model — but neither is it proof.
        assert!(!plan.invalidates_segment(&ObservedIdentity {
            served_model: None,
            ..same
        }));

        // A served-model-required plan refuses publication without the
        // provider's report; validation refuses an adapter with none.
        let mut verified = plan.clone();
        verified.require_verified_served_model = true;
        assert_eq!(verified.validate(now), Ok(()));
        assert_eq!(
            verified.publication_allowed(None),
            Err(PlanRefusal::ServedModelUnverifiable)
        );
        assert_eq!(
            verified.publication_allowed(Some("fixture-model-1")),
            Ok(())
        );
        assert_eq!(
            verified.publication_allowed(Some("fixture-model-2")),
            Err(PlanRefusal::ServedModelUnverifiable)
        );
        assert_eq!(plan.publication_allowed(None), Ok(()));
        verified.adapter.reports_served_model = false;
        assert_eq!(
            verified.validate(now),
            Err(PlanRefusal::ServedModelUnverifiable)
        );
    }

    #[test]
    fn validate_refuses_substitution_expiry_and_typed_controls_stay_separate() {
        let now = 1_000_000;
        let plan = fixture_plan(now);
        assert_eq!(plan.validate(now), Ok(()));
        let refused = |mutate: fn(&mut ExperimentPlan)| {
            let mut p = fixture_plan(now);
            mutate(&mut p);
            p.validate(now)
        };
        assert_eq!(
            refused(|p| p.allow_paid_overflow = true),
            Err(PlanRefusal::PaidOverflow)
        );
        assert_eq!(
            refused(|p| p.fallback_model = Some("fixture-model-0".to_string())),
            Err(PlanRefusal::FallbackModel)
        );
        assert_eq!(
            refused(|p| p.allow_account_rotation = true),
            Err(PlanRefusal::AccountRotation)
        );
        assert_eq!(
            refused(|p| p.expires_at_ms = 1_000_000),
            Err(PlanRefusal::Expired)
        );
        assert_eq!(
            refused(|p| p.initial_allowance_requests = 0),
            Err(PlanRefusal::InvalidAllowance)
        );
        assert_eq!(
            plan.hard_controls(),
            vec![
                HardControl::RequestCount(8),
                HardControl::InputCeiling(4_000),
                HardControl::OutputLimit(64),
            ]
        );
        assert!(plan
            .measured_thresholds()
            .contains(&MeasuredThreshold::QuotaMovement(50)));
        assert_eq!(
            plan.attempt_exposure(),
            Exposure::Bounded {
                input_tokens: 4_000,
                output_tokens: 64
            }
        );
        let mut none = fixture_plan(now);
        none.adapter.output_limit = OutputLimitSemantics::NotSupported;
        assert_eq!(none.attempt_exposure(), Exposure::UnboundedOutput);
        assert!(!none
            .hard_controls()
            .iter()
            .any(|c| matches!(c, HardControl::OutputLimit(_))));

        // E5 review round 3: a plan whose output nothing bounds could never
        // reserve an attempt, and a hard total-token bound below one
        // attempt's reserved exposure (4 000 + 64) could never be kept —
        // both are refused before anything is admitted.
        assert_eq!(none.validate(now), Err(PlanRefusal::UnboundedOutput));
        assert_eq!(
            refused(|p| p.output_limit_tokens = None),
            Err(PlanRefusal::UnboundedOutput)
        );
        assert_eq!(
            refused(|p| p.hard_total_token_bound = Some(4_063)),
            Err(PlanRefusal::HardBoundBelowExposure)
        );
        let mut kept = fixture_plan(now);
        kept.hard_total_token_bound = Some(4_064);
        assert_eq!(kept.validate(now), Ok(()));
        assert!(kept
            .hard_controls()
            .contains(&HardControl::TotalTokenBound(4_064)));
    }
}
