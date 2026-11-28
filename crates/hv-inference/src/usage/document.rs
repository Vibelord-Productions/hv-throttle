//! The team usage document: the body of `GET /hv.inference/1/usage/team`
//! (team wave spec section 4, PR 8).
//!
//! Every figure that is not known is absent or `null`, never `0`, and the
//! two cost bases are two members that nothing adds together:
//!
//! - `cost.basis.subscription_allocated_fee` is the fee period's
//!   subscription fee allocated by measured quota-meter movement
//!   ([`super::allocation`]). An unknown share is `{"fee_period": …,
//!   "unknown": true}` with no `meter_share` and no `micros`.
//! - `cost.basis.overflow_list_price` is the list price of overflow facts:
//!   `known_micros` sums only facts with a known price and
//!   `unknown_requests` counts the requests whose overflow price is unknown.
//!
//! The request lines are grouped by `operation_id` alone, refined by
//! `request_id` (the Rocket! ruling on the usage grouping, and the
//! coordinator's join-key ruling for `run_receipt::join`): `commission` is a
//! scope and filter attribute carried on each operation group, and
//! `turn_key` is a display member on each request and fact. Neither is ever
//! a key. A served request with no usage fact at or below `facts_through` is
//! an unknown line with the closed reason `pending_fact`
//! (`hypervibe.run-receipt/1`, J9).

use hv_contracts::ident::{Id, OperationId};
use hv_contracts::identity::PrincipalRef;
use hv_contracts::model::RequestClass;
use hv_contracts::ports::inference::{CapacityClass, Usage};
use hv_contracts::run_receipt::UnknownReason;
use serde::{Deserialize, Serialize};

/// The route's path, on the local socket and the team origin alike.
pub const TEAM_USAGE_PATH: &str = "/hv.inference/1/usage/team";

/// The document. Decoding refuses unknown members.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamUsageDocument {
    /// The organization read: the team.
    pub team: Id,
    /// When the authenticated read began, RFC 3339 UTC; the listener stamps
    /// this after pure assembly and before serving the document.
    pub as_of: Option<String>,
    /// The authority supplying the usage facts and economics ledger.
    pub source: String,
    /// The window the requests were received in, `[from, to)`.
    pub window: Window,
    /// The team settings revision hv-inferenced last applied (PR 6's
    /// `policy_applications`); `null` when none is applied.
    pub settings_revision: Option<u64>,
    /// The organization's `fact_seq` the read reached: every fact in the
    /// document is at or below it (J9's watermark, recorded once).
    pub facts_through: u64,
    /// The member rows the reader may see.
    pub members: Vec<MemberUsage>,
    /// The team's totals, over every request of the window (and every fact
    /// no request names), whatever rows the reader sees.
    pub totals: Totals,
    /// What the quota poller observed at the window's two ends, per pool and
    /// meter.
    pub quota_movement: Vec<QuotaMovementLine>,
    /// PR 6's burn row at the applied revision, for the window's last UTC
    /// day; `null` when there is none.
    pub budget: Option<BudgetEcho>,
}

/// The window, as RFC 3339 UTC timestamps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    /// The first instant, inclusive.
    pub from: String,
    /// The last instant, exclusive.
    pub to: String,
}

/// One member's row.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberUsage {
    /// The person, as introspection stamped the requests.
    pub principal: PrincipalRef,
    /// The member's requests in the window.
    pub requests: RequestCounts,
    /// The tokens of the member's facts.
    pub usage: TokenUsage,
    /// The two cost bases, never summed.
    pub cost: Cost,
    /// The member's requests, grouped by operation.
    pub operations: Vec<OperationGroup>,
}

/// The totals: a member row's shape without a principal or lines.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Totals {
    /// Every request of the window.
    pub requests: RequestCounts,
    /// The tokens of every fact read.
    pub usage: TokenUsage,
    /// The two cost bases, never summed.
    pub cost: Cost,
}

/// Request counts by route.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestCounts {
    /// Dispatched.
    pub served: u64,
    /// Refused before any upstream byte.
    pub refused: u64,
}

/// Token sums by kind. A count is the sum over the facts that measured it;
/// `null` when served requests exist and no fact measured it. A row with no
/// served request has measured zeros.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenUsage {
    /// Input tokens.
    pub input: Option<u64>,
    /// Output tokens.
    pub output: Option<u64>,
    /// Tokens read from the prompt cache.
    pub cache_read: Option<u64>,
    /// Tokens written to the prompt cache.
    pub cache_write: Option<u64>,
    /// Served requests whose counts are not all known at `facts_through`:
    /// a pending fact, or a fact with an unmeasured count. When it is above
    /// zero, the sums are partial.
    pub unmeasured_requests: u64,
}

/// The cost of a row: never one number.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cost {
    /// The two bases.
    pub basis: CostBases,
}

/// The two bases. Nothing in this crate adds one to the other.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CostBases {
    /// The subscription's fee, allocated by quota-meter movement.
    pub subscription_allocated_fee: AllocatedFee,
    /// The overflow lane's list price.
    pub overflow_list_price: OverflowListPrice,
}

/// A share of the fee period's subscription fee. Known: `fee_period`,
/// `meter_share`, `micros` and `unknown: false`. Unknown: `fee_period` (or
/// `null` when no period is entered) and `unknown: true`, with no
/// `meter_share` and no `micros`, so it can never read as zero.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "AllocatedFeeWire")]
pub struct AllocatedFee {
    /// The fee period, as an RFC 3339 interval `<from>/<to>`.
    pub fee_period: Option<String>,
    /// The member's share of the period's measured meter movement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meter_share: Option<f64>,
    /// The fee times the share, in micro-dollars.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub micros: Option<i64>,
    /// Whether the share is unknown.
    pub unknown: bool,
}

impl AllocatedFee {
    /// An unknown share in `fee_period`.
    pub fn unknown(fee_period: Option<String>) -> Self {
        Self {
            fee_period,
            meter_share: None,
            micros: None,
            unknown: true,
        }
    }

    /// A known share.
    pub fn known(fee_period: String, meter_share: f64, micros: i64) -> Self {
        Self {
            fee_period: Some(fee_period),
            meter_share: Some(meter_share),
            micros: Some(micros),
            unknown: false,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllocatedFeeWire {
    fee_period: Option<String>,
    #[serde(default)]
    meter_share: Option<f64>,
    #[serde(default)]
    micros: Option<i64>,
    unknown: bool,
}

impl TryFrom<AllocatedFeeWire> for AllocatedFee {
    type Error = String;

    fn try_from(wire: AllocatedFeeWire) -> Result<Self, String> {
        match (
            wire.unknown,
            wire.meter_share,
            wire.micros,
            &wire.fee_period,
        ) {
            (true, None, None, _) => Ok(Self::unknown(wire.fee_period)),
            (false, Some(share), Some(micros), Some(period))
                if share.is_finite() && (0.0..=1.0).contains(&share) =>
            {
                Ok(Self::known(period.clone(), share, micros))
            }
            (true, _, _, _) => {
                Err("an unknown allocated fee carries no meter_share and no micros".to_owned())
            }
            _ => Err(
                "a known allocated fee carries fee_period, meter_share in [0, 1] and micros"
                    .to_owned(),
            ),
        }
    }
}

/// The overflow lane at list price.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverflowListPrice {
    /// Complete money for this basis; `null` while any price or attempt is
    /// unknown. `known_micros` remains the explicitly partial subtotal.
    pub micros: Option<i64>,
    /// The sum of the overflow facts whose list price is known.
    pub known_micros: i64,
    /// Requests with an overflow fact whose price is unknown, or a fact whose
    /// basis is not recorded.
    pub unknown_requests: u64,
}

/// One operation: the requests of one `operation_id`, stable across
/// retries. `operation_id` is `null` only for requests refused before their
/// body was read.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationGroup {
    /// The key.
    pub operation_id: Option<OperationId>,
    /// The commission the operation's requests or facts named
    /// (`Attribution.commission`; the fact's `commission`): a scope and
    /// filter attribute, never a key.
    pub commission: Option<String>,
    /// The operation's settlement coverage and valuation bases, stated so a
    /// receipt never shows a pending or unknown cost as zero (L24 A10,
    /// BEY-7611).
    pub coverage: Coverage,
    /// The operation's requests, by request id.
    pub requests: Vec<RequestLine>,
}

/// One operation group's settlement coverage and valuation bases.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    /// Served requests by settlement.
    pub settlement: SettlementCounts,
    /// The operation's attempts (facts) by the basis their cost uses.
    pub valuation: ValuationCounts,
}

/// Served requests by settlement state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementCounts {
    /// Every attempt has a fact at or below `facts_through` with a known
    /// valuation.
    pub settled: u64,
    /// No fact at or below `facts_through` yet (`pending_fact`).
    pub pending: u64,
    /// A fact exists and some attempt's cost is unknown.
    pub unknown: u64,
}

/// Attempts by the basis their cost uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValuationCounts {
    /// Overflow attempts at a known list price.
    pub list_price: u64,
    /// Subscription attempts, valued by the fee period's allocated fee.
    pub allocated_fee: u64,
    /// Attempts whose cost is unknown.
    pub unknown: u64,
}

/// A served request's settlement state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Settlement {
    /// Every attempt is settled with a known valuation.
    Settled,
    /// No fact yet.
    Pending,
    /// Some attempt's cost is unknown.
    Unknown,
}

/// The basis an attempt's cost uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Valuation {
    /// The overflow lane's list price, known (`list_micros`).
    ListPrice,
    /// The subscription: the fee period's allocated fee, no per-request
    /// figure.
    AllocatedFee,
    /// Unknown: an overflow price the price table does not know, or a basis
    /// the fact does not record.
    Unknown,
}

/// One request and its facts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestLine {
    /// Throttle's request id, the refinement of the key.
    pub request_id: Id,
    /// `served` or `refused`.
    pub route: RequestRoute,
    /// The engine's turn id the request named: display only.
    pub turn_key: Option<String>,
    /// A served request's settlement; `null` on a refused one, which reached
    /// no provider.
    pub settlement: Option<Settlement>,
    /// The request's facts at or below `facts_through`, by `fact_seq`.
    pub facts: Vec<FactLine>,
    /// Set on a served request with no fact at or below `facts_through`:
    /// `{"reason": "pending_fact"}`. A later read at a higher watermark
    /// completes it.
    pub unknown: Option<UnknownLine>,
}

/// Why a line's cost is unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnknownLine {
    /// The run receipt's closed reason.
    pub reason: UnknownReason,
}

/// A request's route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestRoute {
    /// Dispatched.
    Served,
    /// Refused before any upstream byte.
    Refused,
}

/// A fact's cost basis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactBasis {
    /// The overflow lane, at list price.
    OverflowListPrice,
    /// The subscription: no per-request cost.
    Subscription,
}

/// One usage fact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactLine {
    /// The fact's place in the organization's monotonic sequence.
    pub fact_seq: u64,
    /// The basis; `null` when the fact does not record one.
    pub basis: Option<FactBasis>,
    /// The recorded capacity axis, distinct from the valuation basis. `null`
    /// only on a fact that states nothing of its cost or pool and whose
    /// settlement is unknown (a call whose cost could not be known); any
    /// other fact without it makes the route unavailable.
    pub capacity_basis: Option<CapacityClass>,
    /// The recorded team or person holding the pool, never the caller.
    pub holder: Option<Id>,
    /// The basis the attempt's cost uses.
    pub valuation: Valuation,
    /// The engine's turn id the fact echoes: display only.
    pub turn_key: Option<String>,
    /// Why the call was made, when recorded.
    pub request_class: Option<RequestClass>,
    /// The served model, when known.
    pub model: Option<String>,
    /// The tokens; unknown counts are `null`.
    pub tokens: Usage,
    /// The list price of an overflow fact; `null` when unknown or when the
    /// fact is a subscription one.
    pub list_micros: Option<i64>,
    /// What the money engine settled; `null` when it did not settle.
    pub settled_micros: Option<i64>,
}

/// What the quota poller observed for one pool and meter at the window's two
/// ends, as utilisation fractions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaMovementLine {
    /// The pool.
    pub pool: String,
    /// The meter: `five_hour` or `seven_day`.
    pub kind: String,
    /// The latest reading at or before `from`, when observed.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub observed_from: Option<f64>,
    /// The latest reading at or before `to`, when observed.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub observed_to: Option<f64>,
    /// Whether either end was not observed ("not observed", never zero).
    pub unknown: bool,
}

/// PR 6's burn row, echoed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetEcho {
    /// The pool.
    pub pool: String,
    /// The budget kind.
    pub kind: String,
    /// The authority at the applied revision.
    pub amount_micros: i64,
    /// The burn so far.
    pub burn_micros: i64,
    /// The UTC day, `YYYY-MM-DD`.
    pub utc_day: String,
    /// Burn settled at a known cost; excludes reservations booked unknown.
    pub settled_micros: i64,
    /// Micros reserved by calls still in flight.
    pub held_micros: i64,
    /// The day's authority, identical to `amount_micros`.
    pub limit_micros: i64,
    /// The next UTC midnight, when the daily domain resets.
    pub reset: String,
}

/// The body of the window refusal, `400 usage_window_too_wide`: the bound
/// the request exceeded, so a client can narrow the window. The route clamps
/// nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowTooWide {
    /// Always `usage_window_too_wide`.
    pub refusal: String,
    /// The registered bound on `to - from`, in seconds
    /// (`inference.usage.team_window_max`).
    pub max_window_seconds: u64,
    /// The bound on request lines one document carries.
    pub max_lines: u64,
    /// The window asked for, in seconds.
    pub window_seconds: u64,
    /// The request lines the window holds, when the line bound was the one
    /// exceeded.
    pub lines: Option<u64>,
}

/// The refusal word of the window bound. The shared constant belongs in
/// `hv_contracts::refusal` (Integration's ruling); it is not
/// there yet, so Throttle's taxonomy mints it here.
pub use hv_contracts::refusal::USAGE_WINDOW_TOO_WIDE;
