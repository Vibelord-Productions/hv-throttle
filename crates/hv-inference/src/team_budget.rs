//! The team daily budget (team wave PR 6; owner @hypervibe.throttle-runtime,
//! BEY-7684; spec `docs/implementation/inference/team-prs-5-8.md` section 2).
//!
//! # One authority
//!
//! The team daily budget is the overflow pool's hard cap on the team server:
//! the subscription has no micro-dollar cap, and the overflow cap has no row
//! of its own. Its amount is the team-scope value of Throttle's registered key
//! [`DAILY_BUDGET_KEY`] in the team settings document, read by revision from
//! hv-service; hv-inferenced never writes team settings and never changes a
//! budget on its own. One store row per money domain `(organization_id,
//! pool = overflow, kind = daily, utc_day)` (`hv_inference.team_budget_burn`,
//! DM-HVI-TEAM-BURN) carries the day's amount, its cumulative burn and the
//! micros held by admitted calls. [`second_authority_findings`] holds the
//! pinned schema to that one row.
//!
//! # The rules
//!
//! - **Proposal, then apply.** A settings revision is recorded as a
//!   [`PolicyApplication`] with no `applied_at` (a proposal) and applied in
//!   one transaction that seeds the day's row from it
//!   (`hv_inference.policy_applications`, DM-HVI-POLICY-APPLICATION).
//! - **Seed if absent.** A day's row is seeded once, from the latest applied
//!   revision, when the day's first admission or application finds none; a
//!   later revision of the same day never rewrites it (no mid-day refill). A
//!   revision without a budget seeds `0`, so a removed or absent budget
//!   expires to zero at the next UTC boundary.
//! - **Refuse before any debit.** A call is admitted only while
//!   `burn + held < amount` and `burn + held + reserve <= amount`
//!   ([`BudgetRow::admits`]); otherwise it is refused
//!   `Capacity { cause: budget, scope: team }`, HTTP 503, with
//!   `retry_after_ms` to the next UTC boundary only when the next day's
//!   amount is known and covers the call ([`BudgetRefusal::spent`]).
//! - **Fail closed.** An organization with no applied revision is refused
//!   `Capacity { cause: pool, scope: team }` with the closed detail
//!   [`SETTINGS_REVISION_MISSING`] and no invented retry.
//! - **Unknown is never zero.** A settled call books its known cost as burn,
//!   or the reserved micros when the cost is unknown ([`Cost::burn_micros`]),
//!   in the same transaction that writes its usage fact.
//! - **Non-fungible.** Burn is per domain: never pooled across teams, pools
//!   or days, and a refusal is never repaired from a sibling domain.
//!
//! The store transactions are the adapters' (`store::sqlite`, and
//! `store::postgres` with feature `pg`); this module holds the vocabulary and
//! the decisions they share, and touches no I/O.

use std::fmt;

use hv_contracts::ident::ShortText;
use hv_contracts::ports::inference::{CapacityCause, CapacityScope, InferenceError};
use serde_json::{json, Map, Value};

use crate::store::catalogue::{TableSpec, TEAM_BUDGET_TABLE};
use crate::store::is_canonical_uuid;

/// The team's default model: Throttle's registered key, team scope.
pub const DEFAULT_MODEL_KEY: &str = "inference.team.default_model";
/// The team's daily budget, `{pool, kind, amount_micros}`: Throttle's
/// registered key, team scope.
pub const DAILY_BUDGET_KEY: &str = "inference.team.daily_budget";
/// The per-person concurrency cap the settings document carries (enforced by
/// the remote admission, team wave PR 5); recorded on the policy application.
pub const PER_PERSON_CONCURRENCY_KEY: &str = "inference.team.per_person_concurrency";
/// The member schema of [`DAILY_BUDGET_KEY`]'s structured value.
pub const DAILY_BUDGET_SCHEMA: &str = "throttle.team-daily-budget/1";
/// The keys the settings read asks for.
pub const TEAM_KEYS_PATTERN: &str = "inference.team.*";
/// Where a revision comes from: the service's settings store.
pub const SETTINGS_SOURCE: &str = "hv_control";
/// A policy application whose revision carries no per-person cap.
pub const CAP_SOURCE_DEFAULT: &str = "default";
/// The typed refusal a policy application records for a default model the
/// catalogue does not list (the port's `model_not_in_catalog` word): never a
/// silent fallback to the previous or the registered default.
pub const MODEL_NOT_IN_CATALOG: &str = "model_not_in_catalog";
/// The closed `Capacity` detail word of an organization with no applicable
/// settings revision (Integration ruling; never a cause).
pub const SETTINGS_REVISION_MISSING: &str = "settings_revision_missing";
/// The `Capacity` detail of a spent budget that the next UTC boundary resets.
pub const BUDGET_SPENT_DETAIL: &str = "team daily budget reached, resets 00:00 UTC";
/// The `Capacity` detail of a budget the next UTC boundary does not reset: no
/// budget, a zero one, or one smaller than the call.
pub const BUDGET_ZERO_DETAIL: &str =
    "team daily budget reached; the next UTC day's budget does not cover this call";
/// The doctor row's id.
pub const DOCTOR_CHECK: &str = "inference.team-budget";
/// Milliseconds in a UTC day.
pub const MS_PER_DAY: u64 = 86_400_000;
/// The registered range of the per-person concurrency cap.
pub const PER_PERSON_CONCURRENCY_RANGE: (i64, i64) = (1, 16);

/// The pool a team budget caps. The subscription has no micro-dollar cap, so
/// the only pool with a budget is the overflow lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BudgetPool {
    /// The API-key overflow lane.
    Overflow,
}

impl BudgetPool {
    /// Every pool.
    pub const ALL: [BudgetPool; 1] = [BudgetPool::Overflow];

    /// The stored and wire spelling.
    pub const fn wire(self) -> &'static str {
        match self {
            BudgetPool::Overflow => "overflow",
        }
    }

    /// The pool spelled `text`.
    pub fn from_wire(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|pool| pool.wire() == text)
    }
}

/// The period a team budget covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BudgetKind {
    /// One UTC day.
    Daily,
}

impl BudgetKind {
    /// Every kind.
    pub const ALL: [BudgetKind; 1] = [BudgetKind::Daily];

    /// The stored and wire spelling.
    pub const fn wire(self) -> &'static str {
        match self {
            BudgetKind::Daily => "daily",
        }
    }

    /// The kind spelled `text`.
    pub fn from_wire(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.wire() == text)
    }
}

/// The cost basis of a settled usage fact (`usage_facts.basis`, 0006).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Basis {
    /// Served on the API-key overflow lane, priced at list.
    OverflowListPrice,
    /// Served on the subscription: no per-request cost.
    Subscription,
}

impl Basis {
    /// Every basis.
    pub const ALL: [Basis; 2] = [Basis::OverflowListPrice, Basis::Subscription];

    /// The stored spelling.
    pub const fn wire(self) -> &'static str {
        match self {
            Basis::OverflowListPrice => "overflow_list_price",
            Basis::Subscription => "subscription",
        }
    }

    /// The basis spelled `text`.
    pub fn from_wire(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|basis| basis.wire() == text)
    }
}

/// The authenticated person and request whose budget decision is recorded.
#[derive(Clone, Debug)]
pub struct AdmissionContext {
    /// Throttle's request id, preserved into the serve loop.
    pub request_id: String,
    /// The stable operation id stamped by DR-20.
    pub operation_id: String,
    /// The admitted principal, never a body claim.
    pub principal_id: String,
    /// The catalogue revision admitted for this request, when present.
    pub catalog_revision: Option<String>,
}

impl AdmissionContext {
    /// A budget decision written atomically with its domain's hold.
    pub fn row(
        &self,
        budget: &BudgetRow,
        policy: &PolicyApplication,
        reserve_micros: i64,
        refusal: Option<&BudgetRefusal>,
    ) -> crate::store::request::AdmissionRow {
        crate::store::request::AdmissionRow {
            request_id: self.request_id.clone(),
            operation_id: Some(self.operation_id.clone()),
            organization_id: budget.organization_id.clone(),
            principal_id: self.principal_id.clone(),
            catalog_revision: self.catalog_revision.clone(),
            cap: Some(policy.per_person_concurrency.unwrap_or(2)),
            cap_source: Some(policy.cap_source.clone()),
            verdict: if refusal.is_some() {
                "refused_budget"
            } else {
                "admitted"
            }
            .to_owned(),
            cause: refusal.map(|_| "budget".to_owned()),
            scope: refusal.map(|_| "team".to_owned()),
            retry_after_ms: refusal
                .and_then(|r| r.retry_after_ms)
                .and_then(|n| i64::try_from(n).ok()),
            budget_domain: Some(
                serde_json::json!({
                    "pool": budget.pool, "kind": budget.kind, "utc_day": budget.utc_day,
                })
                .to_string(),
            ),
            reserved_micros: Some(reserve_micros),
            burn_before_micros: Some(budget.burn_micros),
            ..Default::default()
        }
    }
}

/// How much of a valuation is settled (L24 A09/A10): a fact's, or each
/// call a burn row counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Coverage {
    /// The cost settled at its basis.
    Known,
    /// Not settled yet.
    Pending,
    /// It never will be: the price or the attempt record is unknown, so the
    /// budget booked the reserved micros.
    Unknown,
}

impl Coverage {
    /// Every coverage.
    pub const ALL: [Coverage; 3] = [Coverage::Known, Coverage::Pending, Coverage::Unknown];

    /// The stored spelling.
    pub const fn wire(self) -> &'static str {
        match self {
            Coverage::Known => "known",
            Coverage::Pending => "pending",
            Coverage::Unknown => "unknown",
        }
    }
}

/// What one settlement moves on its row besides `held` and `burn`, by its
/// coverage: `(burn_known, burn_unknown, settled_calls, unknown_calls)`, so
/// the burn stays conserved across its parts. `None` for `pending`: a
/// settlement is never pending.
pub fn settlement_parts(coverage: Coverage, burn_micros: i64) -> Option<(i64, i64, i64, i64)> {
    match coverage {
        Coverage::Known => Some((burn_micros, 0, 1, 0)),
        Coverage::Unknown => Some((0, burn_micros, 0, 1)),
        Coverage::Pending => None,
    }
}

/// The basis a team budget's micros, and a burn row's, are valued at: the
/// overflow lane's list price (L24 A09/A10).
pub const VALUATION_BASIS: Basis = Basis::OverflowListPrice;

/// Why a settings revision could not become a policy application. Nothing is
/// recorded and the last applied revision stays in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// The organization is not a canonical lower-case uuid.
    Organization(String),
    /// The revision is negative.
    Revision(i64),
    /// `inference.team.default_model` is not a non-empty string.
    DefaultModel(String),
    /// `inference.team.daily_budget` is not `{pool, kind, amount_micros}`.
    DailyBudget(String),
    /// `inference.team.per_person_concurrency` is not an integer in range.
    PerPersonConcurrency(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Organization(value) => {
                write!(f, "organization {value:?} is not a canonical uuid")
            }
            PolicyError::Revision(value) => write!(f, "settings revision {value} is negative"),
            PolicyError::DefaultModel(detail) => write!(f, "{DEFAULT_MODEL_KEY}: {detail}"),
            PolicyError::DailyBudget(detail) => write!(f, "{DAILY_BUDGET_KEY}: {detail}"),
            PolicyError::PerPersonConcurrency(detail) => {
                write!(f, "{PER_PERSON_CONCURRENCY_KEY}: {detail}")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// A team's daily budget: the settings value `{pool, kind, amount_micros}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DailyBudget {
    /// The pool it caps: `overflow`.
    pub pool: BudgetPool,
    /// The period: `daily`.
    pub kind: BudgetKind,
    /// Integer micro-dollars per UTC day, at most `i64::MAX`.
    pub amount_micros: u64,
}

impl DailyBudget {
    /// Read the structured value, refusing an unknown member, an unknown pool
    /// or kind, and an amount that is not a non-negative integer that fits a
    /// signed store column.
    pub fn from_value(value: &Value) -> Result<Self, PolicyError> {
        let refuse = |detail: &str| PolicyError::DailyBudget(detail.to_owned());
        let Value::Object(members) = value else {
            return Err(refuse("not an object"));
        };
        if let Some(unknown) = members
            .keys()
            .find(|key| !matches!(key.as_str(), "pool" | "kind" | "amount_micros"))
        {
            return Err(PolicyError::DailyBudget(format!(
                "unknown member {unknown:?}"
            )));
        }
        let pool = members
            .get("pool")
            .and_then(Value::as_str)
            .and_then(BudgetPool::from_wire)
            .ok_or_else(|| refuse("pool is not overflow"))?;
        let kind = members
            .get("kind")
            .and_then(Value::as_str)
            .and_then(BudgetKind::from_wire)
            .ok_or_else(|| refuse("kind is not daily"))?;
        let amount_micros = members
            .get("amount_micros")
            .and_then(Value::as_u64)
            .filter(|amount| i64::try_from(*amount).is_ok())
            .ok_or_else(|| refuse("amount_micros is not an integer in 0..=i64::MAX"))?;
        Ok(Self {
            pool,
            kind,
            amount_micros,
        })
    }

    /// The structured value.
    pub fn to_value(&self) -> Value {
        json!({
            "pool": self.pool.wire(),
            "kind": self.kind.wire(),
            "amount_micros": self.amount_micros,
        })
    }
}

/// One organization's team settings document at a revision, as the service
/// answered `command.config.show` for the scope `team:<organization_id>`.
#[derive(Clone, Debug, PartialEq)]
pub struct TeamSettingsDocument {
    /// The team: the organization.
    pub organization_id: String,
    /// The document's revision.
    pub revision: i64,
    /// The team-scope values, by registered key.
    pub values: Map<String, Value>,
}

/// One row of `hv_inference.policy_applications` (DM-HVI-POLICY-APPLICATION,
/// 0006). Labels are text, as on the fact row, so a bad label reaches the
/// CHECK that refuses it by name; [`PolicyApplication::observe`] is the one
/// constructor a producer uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyApplication {
    pub organization_id: String,
    pub settings_revision: i64,
    /// Microseconds since the Unix epoch, UTC.
    pub observed_at_us: i64,
    /// `None`: a proposal not yet applied.
    pub applied_at_us: Option<i64>,
    pub default_model: Option<String>,
    pub daily_budget_pool: Option<String>,
    pub daily_budget_kind: Option<String>,
    pub daily_budget_micros: Option<i64>,
    pub per_person_concurrency: Option<i32>,
    /// `default` or `team:<settings_revision>`.
    pub cap_source: String,
    /// `hv_control`.
    pub source: String,
    /// [`MODEL_NOT_IN_CATALOG`] when the revision's default model is not an
    /// id the catalogue publishes: the refusal is recorded on the
    /// application, and the default model is not in force.
    pub default_model_refusal: Option<String>,
    /// [`VALUATION_BASIS`] when the revision carries a budget: the basis its
    /// micros are valued at.
    pub budget_valuation_basis: Option<String>,
}

impl PolicyApplication {
    /// The proposal a settings document at its revision makes, observed at
    /// `observed_at_us`. An absent or `null` member is "no team value"; a
    /// present member of the wrong shape refuses the whole revision. The
    /// default model is a catalogue id string, checked with `lists_model`
    /// (the catalogue document's model ids): one it does not list is recorded
    /// with [`MODEL_NOT_IN_CATALOG`], while the rest of the revision applies.
    pub fn observe(
        document: &TeamSettingsDocument,
        observed_at_us: i64,
        lists_model: &dyn Fn(&str) -> bool,
    ) -> Result<Self, PolicyError> {
        if !is_canonical_uuid(&document.organization_id) {
            return Err(PolicyError::Organization(document.organization_id.clone()));
        }
        if document.revision < 0 {
            return Err(PolicyError::Revision(document.revision));
        }
        let member = |key: &str| document.values.get(key).filter(|value| !value.is_null());
        let default_model = match member(DEFAULT_MODEL_KEY) {
            None => None,
            Some(Value::String(model)) if !model.is_empty() => Some(model.clone()),
            Some(_) => {
                return Err(PolicyError::DefaultModel(
                    "not a non-empty string".to_owned(),
                ));
            }
        };
        let budget = member(DAILY_BUDGET_KEY)
            .map(DailyBudget::from_value)
            .transpose()?;
        let (low, high) = PER_PERSON_CONCURRENCY_RANGE;
        let per_person_concurrency = match member(PER_PERSON_CONCURRENCY_KEY) {
            None => None,
            Some(value) => {
                let cap = value
                    .as_i64()
                    .filter(|cap| (low..=high).contains(cap))
                    .and_then(|cap| i32::try_from(cap).ok())
                    .ok_or_else(|| {
                        PolicyError::PerPersonConcurrency(format!(
                            "not an integer in {low}..={high}"
                        ))
                    })?;
                Some(cap)
            }
        };
        let default_model_refusal = default_model
            .as_deref()
            .filter(|model| !lists_model(model))
            .map(|_| MODEL_NOT_IN_CATALOG.to_owned());
        let cap_source = match per_person_concurrency {
            Some(_) => format!("team:{}", document.revision),
            None => CAP_SOURCE_DEFAULT.to_owned(),
        };
        Ok(Self {
            organization_id: document.organization_id.clone(),
            settings_revision: document.revision,
            observed_at_us,
            applied_at_us: None,
            default_model,
            daily_budget_pool: budget.map(|budget| budget.pool.wire().to_owned()),
            daily_budget_kind: budget.map(|budget| budget.kind.wire().to_owned()),
            daily_budget_micros: budget
                .map(|budget| i64::try_from(budget.amount_micros).unwrap_or(i64::MAX)),
            per_person_concurrency,
            cap_source,
            source: SETTINGS_SOURCE.to_owned(),
            default_model_refusal,
            budget_valuation_basis: budget.map(|_| VALUATION_BASIS.wire().to_owned()),
        })
    }

    /// The budget this revision carries, when its labels are the domain's.
    pub fn daily_budget(&self) -> Option<DailyBudget> {
        let pool = BudgetPool::from_wire(self.daily_budget_pool.as_deref()?)?;
        let kind = BudgetKind::from_wire(self.daily_budget_kind.as_deref()?)?;
        let amount_micros = u64::try_from(self.daily_budget_micros?).ok()?;
        Some(DailyBudget {
            pool,
            kind,
            amount_micros,
        })
    }

    /// The amount a day seeded from this revision gets: the budget, or `0`
    /// when the revision carries none (a removed budget expires to zero).
    pub fn seed_amount_micros(&self) -> i64 {
        self.daily_budget().map_or(0, |budget| {
            i64::try_from(budget.amount_micros).unwrap_or(i64::MAX)
        })
    }
}

/// One row of `hv_inference.team_budget_burn` (DM-HVI-TEAM-BURN, 0006): the
/// team budget authority of one money domain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BudgetRow {
    pub organization_id: String,
    /// `overflow`.
    pub pool: String,
    /// `daily`.
    pub kind: String,
    /// `YYYY-MM-DD`, UTC.
    pub utc_day: String,
    pub amount_micros: i64,
    pub burn_micros: i64,
    pub held_micros: i64,
    /// The applied revision that seeded the row.
    pub settings_revision: i64,
    /// Microseconds since the Unix epoch, UTC.
    pub updated_at_us: i64,
    /// The basis the row's micros are valued at: `overflow_list_price`.
    pub valuation_basis: String,
    /// The burn settled at known costs.
    pub burn_known_micros: i64,
    /// The burn booked at the reserved micros for unknown costs; with
    /// `burn_known_micros` it is exactly `burn_micros` (conserved).
    pub burn_unknown_micros: i64,
    /// Calls settled at a known cost.
    pub settled_calls: i64,
    /// Calls booked as unknown.
    pub unknown_calls: i64,
    /// Calls admitted and still held (pending).
    pub pending_calls: i64,
}

impl BudgetRow {
    /// The row a revision seeds for `utc_day`: its budget, no burn, nothing
    /// held.
    pub fn seeded(policy: &PolicyApplication, utc_day: &str, now_us: i64) -> Self {
        Self {
            organization_id: policy.organization_id.clone(),
            pool: BudgetPool::Overflow.wire().to_owned(),
            kind: BudgetKind::Daily.wire().to_owned(),
            utc_day: utc_day.to_owned(),
            amount_micros: policy.seed_amount_micros(),
            burn_micros: 0,
            held_micros: 0,
            settings_revision: policy.settings_revision,
            updated_at_us: now_us,
            valuation_basis: VALUATION_BASIS.wire().to_owned(),
            burn_known_micros: 0,
            burn_unknown_micros: 0,
            settled_calls: 0,
            unknown_calls: 0,
            pending_calls: 0,
        }
    }

    /// Whether a call reserving `reserve_micros` is admitted: something is
    /// left (`burn + held < amount`) and the reservation fits
    /// (`burn + held + reserve <= amount`). A zero budget admits nothing.
    pub fn admits(&self, reserve_micros: u64) -> bool {
        let Ok(reserve) = i64::try_from(reserve_micros) else {
            return false;
        };
        let used = self.burn_micros.saturating_add(self.held_micros);
        used < self.amount_micros && used.saturating_add(reserve) <= self.amount_micros
    }
}

/// A call's reservation against its day's row, from admission until its
/// settlement. It carries its own day, so a call admitted before a UTC
/// boundary settles against the day that admitted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    pub organization_id: String,
    pub pool: String,
    pub kind: String,
    pub utc_day: String,
    pub reserved_micros: u64,
    /// The revision that seeded the row the hold is on.
    pub settings_revision: i64,
}

/// Why a call was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetRefusalKind {
    /// The day's budget cannot take the call: cause `budget`, scope `team`.
    Spent,
    /// No applied settings revision: cause `pool`, scope `team`, detail
    /// [`SETTINGS_REVISION_MISSING`].
    SettingsRevisionMissing,
    /// The budget could not be read or held (its store failed, or no gate is
    /// mounted): cause `pool`, scope `team`, no retry hint. Fail closed.
    Unavailable,
}

/// A refused admission, before any debit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetRefusal {
    pub kind: BudgetRefusalKind,
    pub organization_id: String,
    /// The day that refused, `YYYY-MM-DD`.
    pub utc_day: String,
    /// Milliseconds to the next UTC boundary, only when that boundary is known
    /// to reset the budget for this call; `None` is unknown, never now.
    pub retry_after_ms: Option<u64>,
    /// Why, for a person.
    pub detail: String,
    /// The revision the refusing row was seeded from.
    pub settings_revision: Option<i64>,
}

impl BudgetRefusal {
    /// The day's row cannot take a call reserving `reserve_micros`. The next
    /// UTC boundary resets it only when the next day's amount, the latest
    /// applied revision's, covers the call.
    pub fn spent(
        row: &BudgetRow,
        next_day_amount_micros: i64,
        reserve_micros: u64,
        now_ms: u64,
    ) -> Self {
        let resets = i64::try_from(reserve_micros)
            .is_ok_and(|reserve| next_day_amount_micros > 0 && reserve <= next_day_amount_micros);
        Self {
            kind: BudgetRefusalKind::Spent,
            organization_id: row.organization_id.clone(),
            utc_day: row.utc_day.clone(),
            retry_after_ms: resets.then(|| retry_after_boundary_ms(now_ms)),
            detail: if resets {
                BUDGET_SPENT_DETAIL
            } else {
                BUDGET_ZERO_DETAIL
            }
            .to_owned(),
            settings_revision: Some(row.settings_revision),
        }
    }

    /// No applied revision for the organization: fail closed.
    pub fn settings_revision_missing(organization_id: &str, now_ms: u64) -> Self {
        Self {
            kind: BudgetRefusalKind::SettingsRevisionMissing,
            organization_id: organization_id.to_owned(),
            utc_day: utc_day(now_ms),
            retry_after_ms: None,
            detail: SETTINGS_REVISION_MISSING.to_owned(),
            settings_revision: None,
        }
    }

    /// The budget could not be read or held: refuse, fail closed, with no
    /// retry hint.
    pub fn unavailable(organization_id: &str, now_ms: u64, detail: &str) -> Self {
        Self {
            kind: BudgetRefusalKind::Unavailable,
            organization_id: organization_id.to_owned(),
            utc_day: utc_day(now_ms),
            retry_after_ms: None,
            detail: detail.to_owned(),
            settings_revision: None,
        }
    }

    /// The admission cause.
    pub fn cause(&self) -> CapacityCause {
        match self.kind {
            BudgetRefusalKind::Spent => CapacityCause::Budget,
            BudgetRefusalKind::SettingsRevisionMissing | BudgetRefusalKind::Unavailable => {
                CapacityCause::Pool
            }
        }
    }

    /// Whose limit: always the team's.
    pub fn scope(&self) -> CapacityScope {
        CapacityScope::Team
    }

    /// The port's start error: `Capacity { cause, scope, retry_after_ms,
    /// detail }`, answered with HTTP 503 and never 429.
    pub fn error(&self) -> InferenceError {
        InferenceError::Capacity {
            cause: self.cause(),
            scope: self.scope(),
            retry_after_ms: self.retry_after_ms,
            run_budget: None,
            detail: ShortText::new(&self.detail)
                .unwrap_or_else(|_| ShortText::new("team budget").expect("a static text")),
        }
    }
}

/// What an admission decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Admitted: the reservation is held on the day's row.
    Admitted(Hold),
    /// Refused before any debit.
    Refused(BudgetRefusal),
}

/// One upstream attempt of a call, as the serve loop recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedAttempt {
    /// Served on the overflow lane.
    pub paid: bool,
    /// It answered 2xx.
    pub served: bool,
    /// Its settled micros, when the serve loop priced it.
    pub settled_micros: Option<u64>,
}

/// What a settled call cost the overflow pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cost {
    /// Known: the paid attempts' settled micros (0 when none was paid), and
    /// the basis when any attempt was recorded.
    Known { micros: u64, basis: Option<Basis> },
    /// Not known: a paid attempt without a price, or a record that may be
    /// incomplete.
    Unknown,
}

impl Cost {
    /// The burn a settlement books: the known cost, or the hold's reserved
    /// micros when the cost is unknown; an unknown is never zero.
    pub fn burn_micros(&self, hold: &Hold) -> u64 {
        match self {
            Cost::Known { micros, .. } => *micros,
            Cost::Unknown => hold.reserved_micros,
        }
    }

    /// The settlement coverage the cost gives a fact and a burn row.
    pub fn coverage(&self) -> Coverage {
        match self {
            Cost::Known { .. } => Coverage::Known,
            Cost::Unknown => Coverage::Unknown,
        }
    }

    /// The fact's basis; `None` when unknown.
    pub fn basis(&self) -> Option<Basis> {
        match self {
            Cost::Known { basis, .. } => *basis,
            Cost::Unknown => None,
        }
    }

    /// The fact's settled cost: the overflow price; `None` for a subscription
    /// fact (no per-request cost) and for an unknown cost.
    pub fn fact_cost_micros(&self) -> Option<i64> {
        match self {
            Cost::Known {
                micros,
                basis: Some(Basis::OverflowListPrice),
            } => i64::try_from(*micros).ok(),
            _ => None,
        }
    }
}

/// The cost of a call from its recorded attempts. `complete` says the record
/// is whole: the serving attempt was recorded, or the serve loop answered
/// without streaming. A paid attempt without a price, or an incomplete
/// record, is [`Cost::Unknown`].
pub fn cost_of(attempts: &[ObservedAttempt], complete: bool) -> Cost {
    if !complete
        || attempts
            .iter()
            .any(|attempt| attempt.paid && attempt.settled_micros.is_none())
    {
        return Cost::Unknown;
    }
    let micros = attempts
        .iter()
        .filter(|attempt| attempt.paid)
        .filter_map(|attempt| attempt.settled_micros)
        .fold(0_u64, u64::saturating_add);
    let basis = if attempts.iter().any(|attempt| attempt.paid) {
        Some(Basis::OverflowListPrice)
    } else if attempts.iter().any(|attempt| attempt.served) {
        Some(Basis::Subscription)
    } else {
        None
    };
    Cost::Known { micros, basis }
}

/// One settled fact's join keys and cost, as the store reads them back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactKeys {
    pub request_id: Option<String>,
    pub operation_id: Option<String>,
    pub basis: Option<String>,
    pub settled_cost_micros: Option<i64>,
    pub turn_key: Option<String>,
    pub commission: Option<String>,
    pub settlement_coverage: Option<String>,
}

/// The UTC day of `epoch_ms`, `YYYY-MM-DD`.
pub fn utc_day(epoch_ms: u64) -> String {
    let days = i64::try_from(epoch_ms / MS_PER_DAY).unwrap_or(i64::MAX);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The next UTC boundary after `epoch_ms`, in milliseconds since the epoch.
pub fn next_utc_boundary_ms(epoch_ms: u64) -> u64 {
    (epoch_ms / MS_PER_DAY)
        .saturating_add(1)
        .saturating_mul(MS_PER_DAY)
}

/// Milliseconds from `epoch_ms` to the next UTC boundary: at least 1.
pub fn retry_after_boundary_ms(epoch_ms: u64) -> u64 {
    next_utc_boundary_ms(epoch_ms)
        .saturating_sub(epoch_ms)
        .max(1)
}

/// The civil date of a day count since 1970-01-01 (H. Hinnant's
/// civil_from_days), the inverse of the rollup's `day_bounds_us`.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// One organization's budget state for the doctor row: its latest day's row.
pub fn doctor_detail(rows: &[BudgetRow], now_ms: u64) -> String {
    if rows.is_empty() {
        return "no team budget domain is open on this composition".to_owned();
    }
    let boundary = next_utc_boundary_ms(now_ms);
    let lines: Vec<String> = rows
        .iter()
        .map(|row| {
            format!(
                "{} {} {}/{}: budget {} micros, burn {}, held {}, revision {}, boundary {}T00:00:00Z, valued at {}, burn known {} and unknown {}, calls settled {}, unknown {}, pending {}",
                row.organization_id,
                row.utc_day,
                row.pool,
                row.kind,
                row.amount_micros,
                row.burn_micros,
                row.held_micros,
                row.settings_revision,
                utc_day(boundary),
                row.valuation_basis,
                row.burn_known_micros,
                row.burn_unknown_micros,
                row.settled_calls,
                row.unknown_calls,
                row.pending_calls,
            )
        })
        .collect();
    lines.join("; ")
}

/// The doctor verdict: healthy unless a row's burn passed its budget, which
/// only a settled cost above its reservation can do.
pub fn doctor_verdict(rows: &[BudgetRow], now_ms: u64) -> (bool, String) {
    let ok = rows.iter().all(|row| row.burn_micros <= row.amount_micros);
    (ok, doctor_detail(rows, now_ms))
}

/// The settings read's request body: the team scope of `organization_id`,
/// Throttle's team keys, and the revision already applied, so an unchanged
/// document answers `{"unchanged": true, "revision": n}`.
pub fn config_show_request(organization_id: &str, if_revision_after: Option<i64>) -> Value {
    let mut request = json!({
        "scope": format!("team:{organization_id}"),
        "keys": [TEAM_KEYS_PATTERN],
    });
    if let (Some(revision), Value::Object(members)) = (if_revision_after, &mut request) {
        members.insert("if_revision_after".to_owned(), json!(revision));
    }
    request
}

/// What a settings read answered.
#[derive(Clone, Debug, PartialEq)]
pub enum SettingsRead {
    /// Nothing moved after the revision asked about.
    Unchanged { revision: i64 },
    /// The document at its revision.
    Document(TeamSettingsDocument),
}

/// Why a settings read gave no answer to apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsError {
    /// The service could not be reached or did not answer.
    Unreachable(String),
    /// The service refused the read.
    Refused(String),
    /// The answer is not a settings document of the asked scope.
    Malformed(String),
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SettingsError::Unreachable(detail) => write!(f, "settings unreachable: {detail}"),
            SettingsError::Refused(detail) => write!(f, "settings read refused: {detail}"),
            SettingsError::Malformed(detail) => write!(f, "settings answer malformed: {detail}"),
        }
    }
}

impl std::error::Error for SettingsError {}

/// Read `command.config.show`'s answer for `organization_id`'s team scope.
pub fn parse_config_show_answer(
    organization_id: &str,
    body: &[u8],
) -> Result<SettingsRead, SettingsError> {
    let malformed = |detail: &str| SettingsError::Malformed(detail.to_owned());
    let answer: Value = serde_json::from_slice(body)
        .map_err(|error| SettingsError::Malformed(error.to_string()))?;
    let Value::Object(members) = answer else {
        return Err(malformed("not an object"));
    };
    let revision = members
        .get("revision")
        .and_then(Value::as_i64)
        .filter(|revision| *revision >= 0)
        .ok_or_else(|| malformed("revision is not a non-negative integer"))?;
    if members.get("unchanged") == Some(&Value::Bool(true)) {
        return Ok(SettingsRead::Unchanged { revision });
    }
    let scope = format!("team:{organization_id}");
    if members.get("scope").and_then(Value::as_str) != Some(scope.as_str()) {
        return Err(malformed("the answer's scope is not the asked team scope"));
    }
    let values = match members.get("values") {
        Some(Value::Object(values)) => values.clone(),
        _ => return Err(malformed("values is not an object")),
    };
    Ok(SettingsRead::Document(TeamSettingsDocument {
        organization_id: organization_id.to_owned(),
        revision,
        values,
    }))
}

/// Reads one organization's team settings by revision. hv-inferenced on the
/// team server reads the service's `command.config.show` over
/// `hv-service.sock` with its peer credentials; tests read a fake.
pub trait TeamSettingsSource: Send + Sync {
    /// The document after `if_revision_after`, or `Unchanged`.
    fn read(
        &self,
        organization_id: &str,
        if_revision_after: Option<i64>,
    ) -> Result<SettingsRead, SettingsError>;
}

/// The columns whose name says they hold a cap or budget amount.
const CAP_COLUMN_SUFFIXES: [&str; 5] = [
    "amount_micros",
    "cap_micros",
    "budget_micros",
    "ceiling_micros",
    "limit_micros",
];

/// A column that records the settings value a revision carried, never a row
/// an admission reads: the policy application's observed budget.
const RECORDED_SETTING_COLUMNS: [(&str, &str); 1] =
    [("policy_applications", "daily_budget_micros")];

/// The no-second-authority detector: the pinned schema keeps the team budget
/// in exactly one row per money domain. It is red when the team table is
/// missing, when its amount is not exactly one column, when its key is not
/// the domain `(organization_id, pool, kind, utc_day)`, when its pool is not
/// held to `overflow` by name, or when any other table carries a cap or
/// budget amount (a second cap row, such as an overflow hard-cap table or a
/// subscription micro cap).
pub fn second_authority_findings(tables: &[TableSpec]) -> Vec<String> {
    let mut findings = Vec::new();
    let caps = |table: &TableSpec| -> Vec<&'static str> {
        table
            .columns
            .iter()
            .map(|column| column.name)
            .filter(|name| {
                CAP_COLUMN_SUFFIXES
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
            })
            .collect()
    };
    let mut team_tables = 0;
    for table in tables {
        let cap_columns = caps(table);
        if table.name == TEAM_BUDGET_TABLE {
            team_tables += 1;
            if cap_columns != ["amount_micros"] {
                findings.push(format!(
                    "{TEAM_BUDGET_TABLE} carries the cap amounts {cap_columns:?}, not exactly amount_micros"
                ));
            }
            let key = table.primary_key.map(|(_, columns)| columns.to_vec());
            if key.as_deref() != Some(&["organization_id", "pool", "kind", "utc_day"][..]) {
                findings.push(format!(
                    "{TEAM_BUDGET_TABLE} is keyed by {key:?}, not the money domain (organization_id, pool, kind, utc_day)"
                ));
            }
            if !table
                .checks
                .iter()
                .any(|(name, _)| *name == "team_budget_burn_pool_check")
            {
                findings.push(format!(
                    "{TEAM_BUDGET_TABLE} does not hold its pool to overflow (team_budget_burn_pool_check)"
                ));
            }
            continue;
        }
        for column in cap_columns {
            if !RECORDED_SETTING_COLUMNS.contains(&(table.name, column)) {
                findings.push(format!(
                    "{}.{column} is a second cap amount beside {TEAM_BUDGET_TABLE}.amount_micros",
                    table.name
                ));
            }
        }
    }
    if team_tables != 1 {
        findings.push(format!(
            "the store pins {team_tables} {TEAM_BUDGET_TABLE} tables, not one"
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::catalogue::{ColumnSpec, Logical, TABLES};
    use crate::store::rollup::day_bounds_us;

    const ORG: &str = "22222222-2222-4222-8222-222222222222";

    fn document(values: Value) -> TeamSettingsDocument {
        let Value::Object(values) = values else {
            panic!("an object")
        };
        TeamSettingsDocument {
            organization_id: ORG.to_owned(),
            revision: 7,
            values,
        }
    }

    fn row(amount: i64, burn: i64, held: i64) -> BudgetRow {
        BudgetRow {
            organization_id: ORG.to_owned(),
            pool: "overflow".to_owned(),
            kind: "daily".to_owned(),
            utc_day: utc_day(0),
            amount_micros: amount,
            burn_micros: burn,
            held_micros: held,
            settings_revision: 7,
            updated_at_us: 0,
            ..BudgetRow::default()
        }
    }

    #[test]
    fn utc_days_round_trip_with_the_rollup_s_day_bounds() {
        assert_eq!(utc_day(0), "1970-01-01");
        assert_eq!(utc_day(MS_PER_DAY - 1), "1970-01-01");
        // Every day of 1,500 years from the epoch, leap rules included: the
        // day a millisecond falls in starts where the rollup's parser says.
        for day in (0_u64..548_000).step_by(37) {
            let ms = day * MS_PER_DAY + 12_345;
            let text = utc_day(ms);
            let (start_us, end_us) = day_bounds_us(&text).expect("a valid day");
            assert_eq!(start_us, i64::try_from(day * MS_PER_DAY * 1_000).unwrap());
            assert_eq!(end_us - start_us, 86_400_000_000);
        }
    }

    #[test]
    fn the_boundary_is_the_next_utc_midnight_and_never_now() {
        assert_eq!(next_utc_boundary_ms(0), MS_PER_DAY);
        assert_eq!(next_utc_boundary_ms(MS_PER_DAY - 1), MS_PER_DAY);
        assert_eq!(next_utc_boundary_ms(MS_PER_DAY), 2 * MS_PER_DAY);
        assert_eq!(retry_after_boundary_ms(MS_PER_DAY - 1), 1);
        assert_eq!(retry_after_boundary_ms(MS_PER_DAY), MS_PER_DAY);
    }

    #[test]
    fn the_settings_document_becomes_one_proposal_with_its_cap_source() {
        let applied = PolicyApplication::observe(
            &document(json!({
                DEFAULT_MODEL_KEY: "claude-sonnet-4-6",
                DAILY_BUDGET_KEY: {"pool": "overflow", "kind": "daily", "amount_micros": 25_000_000},
                PER_PERSON_CONCURRENCY_KEY: 3,
            })),
            1_000, &|_| true
        )
        .expect("a valid revision");
        assert_eq!(applied.applied_at_us, None, "observed, not applied");
        assert_eq!(applied.cap_source, "team:7");
        assert_eq!(applied.per_person_concurrency, Some(3));
        assert_eq!(applied.daily_budget_pool.as_deref(), Some("overflow"));
        assert_eq!(applied.seed_amount_micros(), 25_000_000);
        assert_eq!(applied.source, SETTINGS_SOURCE);
        assert_eq!(
            applied.budget_valuation_basis.as_deref(),
            Some("overflow_list_price"),
            "the budget states its valuation basis"
        );
        let bare =
            PolicyApplication::observe(&document(json!({})), 1_000, &|_| true).expect("valid");
        assert_eq!(bare.cap_source, CAP_SOURCE_DEFAULT);
        assert_eq!(bare.daily_budget(), None);
        assert_eq!(bare.budget_valuation_basis, None);
        assert_eq!(
            bare.seed_amount_micros(),
            0,
            "an absent budget seeds zero, never a default amount"
        );
        let null =
            PolicyApplication::observe(&document(json!({DAILY_BUDGET_KEY: null})), 1_000, &|_| {
                true
            })
            .expect("valid");
        assert_eq!(null.seed_amount_micros(), 0, "a removed budget seeds zero");
    }

    /// The default model is a catalogue id: one the catalogue lists is in
    /// force, one it does not is a typed refusal recorded on the application
    /// (never a fallback), and the rest of the revision still applies.
    #[test]
    fn an_unlisted_default_model_is_a_recorded_refusal_and_never_a_fallback() {
        let lists = |model: &str| matches!(model, "claude-sonnet-4-6" | "sonnet");
        let revision = |model: &str| {
            document(json!({
                DEFAULT_MODEL_KEY: model,
                DAILY_BUDGET_KEY: {"pool": "overflow", "kind": "daily", "amount_micros": 9},
            }))
        };
        for listed in ["claude-sonnet-4-6", "sonnet"] {
            let applied = PolicyApplication::observe(&revision(listed), 0, &lists).expect("valid");
            assert_eq!(applied.default_model.as_deref(), Some(listed));
            assert_eq!(applied.default_model_refusal, None);
        }
        let refused = PolicyApplication::observe(&revision("claude-nonesuch-9"), 0, &lists)
            .expect("recorded");
        assert_eq!(refused.default_model.as_deref(), Some("claude-nonesuch-9"));
        assert_eq!(
            refused.default_model_refusal.as_deref(),
            Some(MODEL_NOT_IN_CATALOG)
        );
        assert_eq!(refused.seed_amount_micros(), 9, "the budget still applies");
        // A model object (a ModelRef) is not the descriptor's id string.
        assert!(PolicyApplication::observe(
            &document(json!({DEFAULT_MODEL_KEY: {"pool": "claude", "model": "sonnet"}})),
            0,
            &lists
        )
        .is_err());
    }

    #[test]
    fn a_malformed_team_value_refuses_the_whole_revision() {
        for values in [
            json!({DAILY_BUDGET_KEY: {"pool": "subscription", "kind": "daily", "amount_micros": 1}}),
            json!({DAILY_BUDGET_KEY: {"pool": "overflow", "kind": "weekly", "amount_micros": 1}}),
            json!({DAILY_BUDGET_KEY: {"pool": "overflow", "kind": "daily", "amount_micros": -1}}),
            json!({DAILY_BUDGET_KEY: {"pool": "overflow", "kind": "daily", "amount_micros": 1.5}}),
            json!({DAILY_BUDGET_KEY: {"pool": "overflow", "kind": "daily"}}),
            json!({DAILY_BUDGET_KEY: {"pool": "overflow", "kind": "daily", "amount_micros": 1, "hard_cap_micros": 2}}),
            json!({DAILY_BUDGET_KEY: "25 dollars"}),
            json!({PER_PERSON_CONCURRENCY_KEY: 0}),
            json!({PER_PERSON_CONCURRENCY_KEY: 17}),
            json!({DEFAULT_MODEL_KEY: ""}),
        ] {
            assert!(
                PolicyApplication::observe(&document(values.clone()), 0, &|_| true).is_err(),
                "{values}"
            );
        }
        let mut negative = document(json!({}));
        negative.revision = -1;
        assert_eq!(
            PolicyApplication::observe(&negative, 0, &|_| true),
            Err(PolicyError::Revision(-1))
        );
    }

    #[test]
    fn admission_refuses_at_the_cap_and_admits_inside_it() {
        assert!(row(1_000, 0, 0).admits(1_000));
        assert!(row(1_000, 600, 0).admits(400));
        assert!(!row(1_000, 600, 0).admits(401));
        assert!(!row(1_000, 600, 400).admits(0), "burn + held at the cap");
        assert!(!row(1_000, 1_200, 0).admits(0), "burn past the cap");
        assert!(row(1_000, 300, 300).admits(0));
        assert!(!row(0, 0, 0).admits(0), "a zero budget admits nothing");
        assert!(!row(1_000, 0, 0).admits(u64::MAX));
    }

    #[test]
    fn a_spent_refusal_is_capacity_budget_team_with_the_boundary_only_when_it_resets() {
        let now = 3 * MS_PER_DAY + 1_000;
        let spent = BudgetRefusal::spent(&row(1_000, 1_000, 0), 1_000, 10, now);
        assert_eq!(spent.retry_after_ms, Some(MS_PER_DAY - 1_000));
        match spent.error() {
            InferenceError::Capacity {
                cause,
                scope,
                retry_after_ms,
                detail,
                ..
            } => {
                assert_eq!(cause, CapacityCause::Budget);
                assert_eq!(scope, CapacityScope::Team);
                assert_eq!(retry_after_ms, Some(MS_PER_DAY - 1_000));
                assert_eq!(detail.as_str(), BUDGET_SPENT_DETAIL);
            }
            other => panic!("{other:?}"),
        }
        // The next day's budget is zero, or smaller than the call: the
        // boundary does not reset it, so the retry is unknown, never now.
        for (next, reserve) in [(0, 10), (5, 10)] {
            let refused = BudgetRefusal::spent(&row(1_000, 1_000, 0), next, reserve, now);
            assert_eq!(refused.retry_after_ms, None);
            assert_eq!(refused.detail, BUDGET_ZERO_DETAIL);
            assert_eq!(refused.cause(), CapacityCause::Budget);
        }
    }

    #[test]
    fn a_missing_revision_is_capacity_pool_team_with_detail_settings_revision_missing_and_no_invented_retry_after_ms(
    ) {
        let missing = BudgetRefusal::settings_revision_missing(ORG, 5);
        match missing.error() {
            InferenceError::Capacity {
                cause,
                scope,
                retry_after_ms,
                detail,
                ..
            } => {
                assert_eq!(cause, CapacityCause::Pool);
                assert_eq!(scope, CapacityScope::Team);
                assert_eq!(retry_after_ms, None);
                assert_eq!(detail.as_str(), SETTINGS_REVISION_MISSING);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_unknown_price_settles_at_the_reserved_micros_and_marks_cost_unknown() {
        let hold = Hold {
            organization_id: ORG.to_owned(),
            pool: "overflow".to_owned(),
            kind: "daily".to_owned(),
            utc_day: utc_day(0),
            reserved_micros: 700,
            settings_revision: 7,
        };
        let unpriced = [ObservedAttempt {
            paid: true,
            served: true,
            settled_micros: None,
        }];
        let cost = cost_of(&unpriced, true);
        assert_eq!(cost, Cost::Unknown);
        assert_eq!(cost.burn_micros(&hold), 700, "never zero, never released");
        assert_eq!(cost.fact_cost_micros(), None, "the fact says unknown");
        assert_eq!(cost.basis(), None);
        // An incomplete record is unknown too, whatever it shows.
        assert_eq!(cost_of(&[], false).burn_micros(&hold), 700);
        let priced = [
            ObservedAttempt {
                paid: true,
                served: false,
                settled_micros: Some(0),
            },
            ObservedAttempt {
                paid: true,
                served: true,
                settled_micros: Some(420),
            },
        ];
        let known = cost_of(&priced, true);
        assert_eq!(known.burn_micros(&hold), 420);
        assert_eq!(known.basis(), Some(Basis::OverflowListPrice));
        assert_eq!(known.fact_cost_micros(), Some(420));
        let subscription = cost_of(
            &[ObservedAttempt {
                paid: false,
                served: true,
                settled_micros: None,
            }],
            true,
        );
        assert_eq!(subscription.burn_micros(&hold), 0);
        assert_eq!(subscription.basis(), Some(Basis::Subscription));
        assert_eq!(
            subscription.fact_cost_micros(),
            None,
            "a subscription fact carries no per-request cost"
        );
    }

    /// The twin: coercing an unknown price to zero would release the hold.
    #[test]
    fn sabotage_coercing_unknown_to_zero_turns_the_fact_test_red() {
        let hold = Hold {
            organization_id: ORG.to_owned(),
            pool: "overflow".to_owned(),
            kind: "daily".to_owned(),
            utc_day: utc_day(0),
            reserved_micros: 700,
            settings_revision: 7,
        };
        let coerced = |attempts: &[ObservedAttempt]| -> u64 {
            attempts
                .iter()
                .map(|attempt| attempt.settled_micros.unwrap_or(0))
                .sum()
        };
        let unpriced = [ObservedAttempt {
            paid: true,
            served: true,
            settled_micros: None,
        }];
        assert_ne!(
            coerced(&unpriced),
            cost_of(&unpriced, true).burn_micros(&hold),
            "the detector cannot tell a coerced zero from the reserved micros"
        );
    }

    #[test]
    fn the_settings_read_is_by_revision_and_refuses_another_scope() {
        let first = config_show_request(ORG, None);
        assert_eq!(first["scope"], format!("team:{ORG}"));
        assert_eq!(first["keys"], json!([TEAM_KEYS_PATTERN]));
        assert!(first.get("if_revision_after").is_none());
        let poll = config_show_request(ORG, Some(4));
        assert_eq!(poll["if_revision_after"], 4);
        assert_eq!(
            parse_config_show_answer(ORG, br#"{"unchanged":true,"revision":4}"#),
            Ok(SettingsRead::Unchanged { revision: 4 })
        );
        let answer = format!(
            r#"{{"scope":"team:{ORG}","revision":5,"values":{{"{DAILY_BUDGET_KEY}":{{"pool":"overflow","kind":"daily","amount_micros":9}}}}}}"#
        );
        match parse_config_show_answer(ORG, answer.as_bytes()) {
            Ok(SettingsRead::Document(document)) => {
                assert_eq!(document.revision, 5);
                assert_eq!(document.organization_id, ORG);
                assert!(document.values.contains_key(DAILY_BUDGET_KEY));
            }
            other => panic!("{other:?}"),
        }
        let other_team = answer.replace(ORG, "33333333-3333-4333-8333-333333333333");
        assert!(matches!(
            parse_config_show_answer(ORG, other_team.as_bytes()),
            Err(SettingsError::Malformed(_))
        ));
        assert!(parse_config_show_answer(ORG, b"not json").is_err());
        assert!(parse_config_show_answer(ORG, br#"{"unchanged":true}"#).is_err());
    }

    #[test]
    fn the_doctor_row_names_budget_burn_held_and_boundary() {
        let (ok, detail) = doctor_verdict(&[row(1_000, 250, 100)], 0);
        assert!(ok);
        for needle in [
            ORG,
            "budget 1000 micros",
            "burn 250",
            "held 100",
            "boundary 1970-01-02T00:00:00Z",
        ] {
            assert!(detail.contains(needle), "{needle}: {detail}");
        }
        let (over, _) = doctor_verdict(&[row(1_000, 1_001, 0)], 0);
        assert!(!over);
        let (empty_ok, empty) = doctor_verdict(&[], 0);
        assert!(empty_ok);
        assert!(empty.contains("no team budget domain"));
    }

    #[test]
    fn the_pinned_store_keeps_one_cap_row_per_domain() {
        assert_eq!(second_authority_findings(&TABLES), Vec::<String>::new());
    }

    /// The twins of the no-second-authority rule: a second cap table, a cap
    /// column on another table, and a widened domain key each turn the
    /// detector red.
    #[test]
    fn sabotage_a_second_cap_row_turns_the_no_second_authority_detector_red() {
        const HARD_CAP_COLUMNS: &[ColumnSpec] = &[
            ColumnSpec {
                name: "organization_id",
                logical: Logical::Uuid,
                nullable: false,
                since: 6,
            },
            ColumnSpec {
                name: "hard_cap_micros",
                logical: Logical::Int64,
                nullable: false,
                since: 6,
            },
        ];
        let mut planted: Vec<TableSpec> = TABLES.to_vec();
        planted.push(TableSpec {
            name: "overflow_hard_caps",
            since: 6,
            columns: HARD_CAP_COLUMNS,
            primary_key: Some(("overflow_hard_caps_pkey", &["organization_id"])),
            uniques: &[],
            indexes: &[],
            checks: &[],
        });
        let findings = second_authority_findings(&planted);
        assert!(
            findings
                .iter()
                .any(|finding| finding.contains("overflow_hard_caps.hard_cap_micros")),
            "{findings:?}"
        );

        let mut duplicated: Vec<TableSpec> = TABLES.to_vec();
        let team = *duplicated
            .iter()
            .find(|table| table.name == TEAM_BUDGET_TABLE)
            .expect("pinned");
        duplicated.push(team);
        assert!(
            second_authority_findings(&duplicated)
                .iter()
                .any(|finding| finding.contains("2 team_budget_burn tables")),
            "a second burn table is a second authority"
        );

        let mut widened: Vec<TableSpec> = TABLES.to_vec();
        for table in &mut widened {
            if table.name == TEAM_BUDGET_TABLE {
                table.primary_key =
                    Some(("team_budget_burn_pkey", &["organization_id", "utc_day"]));
                table.checks = &[];
            }
        }
        let findings = second_authority_findings(&widened);
        assert!(
            findings
                .iter()
                .any(|finding| finding.contains("money domain")),
            "{findings:?}"
        );
        assert!(
            findings.iter().any(|finding| finding.contains("pool")),
            "{findings:?}"
        );
    }
}
