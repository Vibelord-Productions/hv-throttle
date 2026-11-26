//! Build the team usage document from one store snapshot and the economics
//! read, and give a reader its J9 usage read.
//!
//! The snapshot is what one read transaction of hv-inference's store returns
//! ([`UsageSnapshot`]): the requests received in the window (DM-HVI-REQUEST,
//! the stamp introspection gave them), the usage facts of those requests at
//! or below `facts_through` (DM-HVI-USAGE-FACT), the quota readings at the
//! window's two ends and over the fee period (DM-HVI-QUOTA-OBSERVATION), the
//! period's subscription uses, and PR 6's applied revision and burn row. A
//! fact names its request by `request_id`; the member is the request's
//! stamped principal, never a fact or body member. A fact whose request is
//! not in the store counts in the totals only.

use std::collections::BTreeMap;

use hv_contracts::ident::{Id, Name, OperationId};
use hv_contracts::identity::PrincipalRef;
use hv_contracts::model::RequestClass;
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::inference::{CapacityClass, Usage};
use hv_contracts::run_receipt::{
    CapacityBasis as ReceiptCapacityBasis, Settlement as ReceiptSettlement, UnknownReason,
    UsageRead, UsageRecord, Valuation as ReceiptValuation,
};

use super::allocation::{
    allocate, Allocation, AllocationInputs, CalibratedSegment, FeePeriod, MeterReading,
    SubscriptionUse,
};
use super::document::{
    AllocatedFee, BudgetEcho, Cost, CostBases, Coverage, FactBasis, FactLine, MemberUsage,
    OperationGroup, OverflowListPrice, QuotaMovementLine, RequestCounts, RequestLine, RequestRoute,
    Settlement, TeamUsageDocument, TokenUsage, Totals, UnknownLine, Valuation, Window,
};
use super::query::UsageQuery;
use super::scope::ReaderScope;

/// The most request lines one document carries: the run receipt's line
/// bound, so one document can feed one receipt.
pub const LINES_MAX: usize = hv_contracts::run_receipt::RUN_RECEIPT_LINES_MAX;

/// One request record, as introspection stamped it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestRecord {
    /// Throttle's request id.
    pub request_id: String,
    /// The engine's operation id, when the body was read.
    pub operation_id: Option<String>,
    /// When it was received, microseconds since the epoch.
    pub received_at_us: i64,
    /// Served or refused.
    pub route: RequestRoute,
    /// The stamped person; `None` on a request no session stamped.
    pub principal: Option<PrincipalRef>,
    /// `Attribution.commission`, when the port carries it: a scope and
    /// filter attribute.
    pub commission: Option<String>,
    /// `Attribution.turn_key`: display only.
    pub turn_key: Option<String>,
}

/// One usage fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactRecord {
    /// Its place in the organization's sequence.
    pub fact_seq: u64,
    /// The request it belongs to, when the producer named one.
    pub request_id: Option<String>,
    /// The operation the fact names, stable across retries.
    pub operation_id: Option<String>,
    /// The recorded settlement, independent of whether its price is known.
    pub settlement: Option<Settlement>,
    /// The commission the fact names (PR 6's column): a filter attribute.
    pub commission: Option<String>,
    /// When it occurred, microseconds since the epoch.
    pub occurred_at_us: i64,
    /// Its basis, when recorded.
    pub basis: Option<FactBasis>,
    /// The recorded capacity class, independent of cost valuation.
    pub capacity_basis: Option<CapacityClass>,
    /// The recorded team or person holding that capacity.
    pub holder: Option<Id>,
    /// Its pool.
    pub pool: Option<String>,
    /// The echoed turn key.
    pub turn_key: Option<String>,
    /// Why the call was made.
    pub request_class: Option<RequestClass>,
    /// The served model.
    pub model: Option<String>,
    /// The tokens; unknown counts are `None`.
    pub tokens: Usage,
    /// The list price, when known.
    pub list_micros: Option<i64>,
    /// The settlement, when settled.
    pub settled_micros: Option<i64>,
}

/// One pool and meter's readings at the window's two ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaEnds {
    /// The pool.
    pub pool: String,
    /// The meter.
    pub kind: String,
    /// The latest utilisation at or before `from`, in ppm.
    pub at_from_ppm: Option<u32>,
    /// The latest utilisation at or before `to`, in ppm.
    pub at_to_ppm: Option<u32>,
}

/// PR 6's burn row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetRecord {
    /// The pool.
    pub pool: String,
    /// The budget kind.
    pub kind: String,
    /// The UTC day.
    pub utc_day: String,
    /// The authority.
    pub amount_micros: i64,
    /// The burn.
    pub burn_micros: i64,
    /// Known settled burn; unknown reservations remain in `burn_micros`.
    pub settled_micros: i64,
    /// Reservations still held.
    pub held_micros: i64,
}

/// One read transaction's rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsageSnapshot {
    /// The organization's greatest `fact_seq` the read saw; 0 with no fact.
    pub facts_through: u64,
    /// The greatest `facts_through` an earlier read served, from
    /// DM-HVI-USAGE-READ; the read refuses to move below it.
    pub last_served: Option<u64>,
    /// The applied settings revision.
    pub settings_revision: Option<u64>,
    /// The requests received in the window.
    pub requests: Vec<RequestRecord>,
    /// Their facts at or below `facts_through`, and the facts of the window
    /// that name no stored request.
    pub facts: Vec<FactRecord>,
    /// The readings at the window's ends.
    pub quota: Vec<QuotaEnds>,
    /// The burn row.
    pub budget: Option<BudgetRecord>,
    /// The allocation meter's readings over the fee period.
    pub meter_readings: Vec<MeterReading>,
    /// The fee period's subscription uses.
    pub period_uses: Vec<SubscriptionUse>,
    /// The window holds more requests than the store reads for one document:
    /// the read refuses rather than serve a partial one.
    pub requests_over_pin: bool,
    /// The period's uses or readings could not be read whole (more than the
    /// store reads, or uses of more than one pool): every allocated share is
    /// unknown rather than computed from part of the period.
    pub allocation_incomplete: bool,
}

/// What Throttle's economics ledger gives the allocation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EconomicsRead {
    /// The fee period the window falls in; `None` until entered.
    pub period: Option<FeePeriod>,
    /// The calibration segments covering it.
    pub segments: Vec<CalibratedSegment>,
}

/// The document would carry more request lines than [`LINES_MAX`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinesExceeded {
    /// The lines the window holds.
    pub lines: u64,
}

/// A request and its facts.
struct Joined<'a> {
    request: &'a RequestRecord,
    facts: Vec<&'a FactRecord>,
}

/// Running sums over a set of requests and facts.
#[derive(Default)]
struct Sums {
    served: u64,
    refused: u64,
    input: Option<u64>,
    output: Option<u64>,
    cache_read: Option<u64>,
    cache_write: Option<u64>,
    unmeasured: u64,
    known_micros: i64,
    unknown_overflow: u64,
    incomplete_basis: bool,
}

fn add(slot: &mut Option<u64>, value: Option<u64>) {
    if let Some(value) = value {
        *slot = Some(slot.unwrap_or(0).saturating_add(value));
    }
}

impl Sums {
    /// One request with its facts (or one fact with no request).
    fn take(&mut self, route: RequestRoute, facts: &[&FactRecord]) {
        if route == RequestRoute::Refused {
            self.refused += 1;
            return;
        }
        self.served += 1;
        if facts.is_empty() {
            // Pending: nothing is known of it yet, its basis included.
            self.unmeasured += 1;
            self.incomplete_basis = true;
            return;
        }
        let mut unmeasured = false;
        let mut overflow_unknown = false;
        for fact in facts {
            let tokens = &fact.tokens;
            add(&mut self.input, tokens.input_tokens);
            add(&mut self.output, tokens.output_tokens);
            add(&mut self.cache_read, tokens.cache_read_tokens);
            add(&mut self.cache_write, tokens.cache_write_tokens);
            unmeasured |= tokens.input_tokens.is_none()
                || tokens.output_tokens.is_none()
                || tokens.cache_read_tokens.is_none()
                || tokens.cache_write_tokens.is_none();
            match (fact.basis, fact.list_micros) {
                (Some(FactBasis::OverflowListPrice), Some(micros)) => {
                    self.known_micros = self.known_micros.saturating_add(micros);
                }
                (Some(FactBasis::OverflowListPrice), None) => overflow_unknown = true,
                (Some(FactBasis::Subscription), _) => {}
                (None, _) => {
                    overflow_unknown = true;
                    self.incomplete_basis = true;
                }
            }
        }
        self.unmeasured += u64::from(unmeasured);
        self.unknown_overflow += u64::from(overflow_unknown);
    }

    fn usage(&self) -> TokenUsage {
        // With no served request every count is a measured zero; otherwise
        // a count no fact measured is unknown.
        let zero = |slot: Option<u64>| {
            if self.served == 0 {
                Some(slot.unwrap_or(0))
            } else {
                slot
            }
        };
        TokenUsage {
            input: zero(self.input),
            output: zero(self.output),
            cache_read: zero(self.cache_read),
            cache_write: zero(self.cache_write),
            unmeasured_requests: self.unmeasured,
        }
    }

    fn cost(&self, allocated: AllocatedFee) -> Cost {
        let allocated = if self.incomplete_basis && !allocated.unknown {
            AllocatedFee::unknown(allocated.fee_period)
        } else {
            allocated
        };
        Cost {
            basis: CostBases {
                subscription_allocated_fee: allocated,
                overflow_list_price: OverflowListPrice {
                    micros: (self.unknown_overflow == 0 && !self.incomplete_basis)
                        .then_some(self.known_micros),
                    known_micros: self.known_micros,
                    unknown_requests: self.unknown_overflow,
                },
            },
        }
    }
}

/// The basis an attempt's cost uses.
fn valuation(fact: &FactRecord) -> Valuation {
    match (fact.basis, fact.list_micros) {
        (Some(FactBasis::OverflowListPrice), Some(_)) => Valuation::ListPrice,
        (Some(FactBasis::Subscription), _) => Valuation::AllocatedFee,
        _ => Valuation::Unknown,
    }
}

fn fact_line(fact: &FactRecord) -> FactLine {
    FactLine {
        fact_seq: fact.fact_seq,
        basis: fact.basis,
        capacity_basis: fact.capacity_basis,
        holder: fact.holder.clone(),
        valuation: valuation(fact),
        turn_key: fact.turn_key.clone(),
        request_class: fact.request_class,
        model: fact.model.clone(),
        tokens: fact.tokens.clone(),
        list_micros: match fact.basis {
            Some(FactBasis::OverflowListPrice) => fact.list_micros,
            _ => None,
        },
        settled_micros: fact.settled_micros,
    }
}

fn request_line(joined: &Joined<'_>) -> Option<RequestLine> {
    let request_id = Id::new(&joined.request.request_id).ok()?;
    let mut facts: Vec<FactLine> = joined.facts.iter().map(|fact| fact_line(fact)).collect();
    facts.sort_by_key(|fact| fact.fact_seq);
    let unknown =
        (joined.request.route == RequestRoute::Served && facts.is_empty()).then_some(UnknownLine {
            reason: UnknownReason::PendingFact,
        });
    let settlement = match joined.request.route {
        RequestRoute::Refused => None,
        RequestRoute::Served if facts.is_empty() => Some(Settlement::Pending),
        RequestRoute::Served
            if joined
                .facts
                .iter()
                .any(|fact| fact.settlement == Some(Settlement::Unknown)) =>
        {
            Some(Settlement::Unknown)
        }
        RequestRoute::Served
            if joined
                .facts
                .iter()
                .any(|fact| fact.settlement == Some(Settlement::Pending)) =>
        {
            Some(Settlement::Pending)
        }
        RequestRoute::Served
            if facts
                .iter()
                .any(|fact| fact.valuation == Valuation::Unknown) =>
        {
            Some(Settlement::Unknown)
        }
        RequestRoute::Served => Some(Settlement::Settled),
    };
    Some(RequestLine {
        request_id,
        route: joined.request.route,
        turn_key: joined.request.turn_key.clone(),
        settlement,
        facts,
        unknown,
    })
}

fn operation_groups(joined: &[&Joined<'_>]) -> Vec<OperationGroup> {
    let mut groups: BTreeMap<Option<OperationId>, (Option<String>, Vec<RequestLine>)> =
        BTreeMap::new();
    let mut ordered: Vec<&&Joined<'_>> = joined.iter().collect();
    ordered.sort_by_key(|joined| {
        (
            joined.request.received_at_us,
            joined.request.request_id.clone(),
        )
    });
    for joined in ordered {
        let key = joined
            .request
            .operation_id
            .as_deref()
            .and_then(|id| OperationId::new(id).ok());
        let entry = groups.entry(key).or_insert((None, Vec::new()));
        if entry.0.is_none() {
            // The request's recorded commission, else its facts'.
            entry.0 = joined
                .request
                .commission
                .clone()
                .or_else(|| joined.facts.iter().find_map(|fact| fact.commission.clone()));
        }
        if let Some(line) = request_line(joined) {
            entry.1.push(line);
        }
    }
    groups
        .into_iter()
        .map(|(operation_id, (commission, mut requests))| {
            requests.sort_by(|a, b| a.request_id.as_str().cmp(b.request_id.as_str()));
            let mut coverage = Coverage::default();
            for line in &requests {
                match line.settlement {
                    Some(Settlement::Settled) => coverage.settlement.settled += 1,
                    Some(Settlement::Pending) => coverage.settlement.pending += 1,
                    Some(Settlement::Unknown) => coverage.settlement.unknown += 1,
                    None => {}
                }
                for fact in &line.facts {
                    match fact.valuation {
                        Valuation::ListPrice => coverage.valuation.list_price += 1,
                        Valuation::AllocatedFee => coverage.valuation.allocated_fee += 1,
                        Valuation::Unknown => coverage.valuation.unknown += 1,
                    }
                }
            }
            OperationGroup {
                operation_id,
                commission,
                coverage,
                requests,
            }
        })
        .collect()
}

fn ppm_fraction(ppm: u32) -> f64 {
    f64::from(ppm) / 1_000_000.0
}

/// Assemble the document `scope` may read.
pub fn assemble(
    query: &UsageQuery,
    scope: &ReaderScope,
    snapshot: &UsageSnapshot,
    economics: &EconomicsRead,
    allocation_meter: &str,
) -> Result<TeamUsageDocument, LinesExceeded> {
    let known: BTreeMap<&str, &RequestRecord> = snapshot
        .requests
        .iter()
        .map(|request| (request.request_id.as_str(), request))
        .collect();
    let mut by_request: BTreeMap<&str, Vec<&FactRecord>> = BTreeMap::new();
    let mut unattributed: Vec<&FactRecord> = Vec::new();
    for fact in snapshot
        .facts
        .iter()
        .filter(|fact| fact.fact_seq <= snapshot.facts_through)
    {
        match fact.request_id.as_deref() {
            Some(id)
                if known.get(id).is_some_and(|request| {
                    fact.operation_id
                        .as_ref()
                        .is_none_or(|operation| request.operation_id.as_ref() == Some(operation))
                }) =>
            {
                by_request.entry(id).or_default().push(fact);
            }
            _ => unattributed.push(fact),
        }
    }
    let requests: Vec<&RequestRecord> = snapshot
        .requests
        .iter()
        .filter(|request| {
            query.commission.as_ref().is_none_or(|commission| {
                request.commission.as_deref().or_else(|| {
                    by_request
                        .get(request.request_id.as_str())
                        .and_then(|facts| facts.iter().find_map(|fact| fact.commission.as_deref()))
                }) == Some(commission.as_str())
            })
        })
        .collect();
    let joined: Vec<Joined<'_>> = requests
        .iter()
        .map(|request| Joined {
            request,
            facts: by_request
                .get(request.request_id.as_str())
                .cloned()
                .unwrap_or_default(),
        })
        .collect();

    if snapshot.requests_over_pin {
        return Err(LinesExceeded {
            lines: snapshot.requests.len() as u64,
        });
    }

    // The member rows the reader sees, and the line bound over them.
    let mut members: BTreeMap<&PrincipalRef, Vec<&Joined<'_>>> = BTreeMap::new();
    for item in &joined {
        if let Some(principal) = &item.request.principal {
            if scope.sees(principal) {
                members.entry(principal).or_default().push(item);
            }
        }
    }
    if let ReaderScope::Own(own) | ReaderScope::Alone(own) = scope {
        members.entry(own).or_default();
    }
    let lines: usize = members.values().map(Vec::len).sum();
    if lines > LINES_MAX {
        return Err(LinesExceeded {
            lines: lines as u64,
        });
    }

    let allocation: Allocation = allocate(AllocationInputs {
        period: economics
            .period
            .as_ref()
            .filter(|_| !snapshot.allocation_incomplete),
        readings: &snapshot.meter_readings,
        uses: &snapshot.period_uses,
        segments: &economics.segments,
    });

    let member_rows: Vec<MemberUsage> = members
        .into_iter()
        .map(|(principal, items)| {
            let mut sums = Sums::default();
            for item in &items {
                sums.take(item.request.route, &item.facts);
            }
            MemberUsage {
                principal: principal.clone(),
                requests: RequestCounts {
                    served: sums.served,
                    refused: sums.refused,
                },
                usage: sums.usage(),
                cost: sums.cost(allocation.share_of(principal)),
                operations: operation_groups(&items),
            }
        })
        .collect();

    // The totals are the team's, except for a reader who reads alone: its
    // totals are the sums of its own requests, with its own share of the
    // fee, and no fact that names no request.
    let alone = match scope {
        ReaderScope::Alone(own) => Some(own),
        ReaderScope::AllMembers | ReaderScope::Own(_) => None,
    };
    let mut totals = Sums::default();
    for item in &joined {
        if alone.is_none_or(|own| item.request.principal.as_ref() == Some(own)) {
            totals.take(item.request.route, &item.facts);
        }
    }
    if query.commission.is_none() && alone.is_none() {
        for fact in &unattributed {
            totals.take(RequestRoute::Served, std::slice::from_ref(fact));
        }
    }
    let totals = Totals {
        requests: RequestCounts {
            served: totals.served,
            refused: totals.refused,
        },
        usage: totals.usage(),
        cost: totals.cost(alone.map_or_else(|| allocation.total(), |own| allocation.share_of(own))),
    };

    // Quota movement: every observed pool and meter, and the allocation meter
    // of every pool the window's subscription facts used, observed or not.
    let mut quota: BTreeMap<(String, String), (Option<u32>, Option<u32>)> = snapshot
        .quota
        .iter()
        .map(|ends| {
            (
                (ends.pool.clone(), ends.kind.clone()),
                (ends.at_from_ppm, ends.at_to_ppm),
            )
        })
        .collect();
    for fact in &snapshot.facts {
        if let (Some(FactBasis::Subscription), Some(pool)) = (fact.basis, &fact.pool) {
            quota
                .entry((pool.clone(), allocation_meter.to_owned()))
                .or_insert((None, None));
        }
    }
    // A reader who reads alone reads no pool of the team.
    if alone.is_some() {
        quota.clear();
    }
    let quota_movement = quota
        .into_iter()
        .map(|((pool, kind), (from, to))| QuotaMovementLine {
            pool,
            kind,
            observed_from: from.map(ppm_fraction),
            observed_to: to.map(ppm_fraction),
            unknown: from.is_none() || to.is_none(),
        })
        .collect();

    Ok(TeamUsageDocument {
        team: query.team.clone(),
        as_of: None,
        source: "hv-inference".to_owned(),
        window: Window {
            from: query.from_text(),
            to: query.to_text(),
        },
        settings_revision: snapshot.settings_revision,
        facts_through: snapshot.facts_through,
        members: member_rows,
        totals,
        quota_movement,
        budget: snapshot
            .budget
            .as_ref()
            .filter(|_| alone.is_none())
            .map(|budget| BudgetEcho {
                pool: budget.pool.clone(),
                kind: budget.kind.clone(),
                amount_micros: budget.amount_micros,
                burn_micros: budget.burn_micros,
                utc_day: budget.utc_day.clone(),
                settled_micros: budget.settled_micros,
                held_micros: budget.held_micros,
                limit_micros: budget.amount_micros,
                reset: super::query::parse_rfc3339(&format!("{}T00:00:00Z", budget.utc_day))
                    .map(|day| super::query::format_rfc3339(day.saturating_add(86_400_000_000)))
                    .unwrap_or_default(),
            }),
    })
}

/// A member row's facts as the run receipt's usage read (J9): one record per
/// fact that names an operation, keyed by `operation_id` and refined by
/// `request_id`, under the document's `facts_through`. `turn_key` and
/// `commission` are display members and never reach the join.
pub fn usage_read(document: &TeamUsageDocument, member: &MemberUsage) -> UsageRead {
    let micros = |value: Option<i64>| value.and_then(|v| u64::try_from(v).ok()).map(MicroDollars);
    let mut facts = Vec::new();
    for group in &member.operations {
        let Some(operation_id) = &group.operation_id else {
            continue;
        };
        for request in &group.requests {
            for fact in &request.facts {
                let record = UsageRecord {
                    fact_seq: fact.fact_seq,
                    operation_id: Some(operation_id.clone()),
                    request_id: Id::new(request.request_id.as_str()).ok(),
                    request_class: fact.request_class,
                    model: fact
                        .model
                        .as_deref()
                        .and_then(|model| Name::new(model).ok()),
                    tokens: fact.tokens.clone(),
                    settled_micros: micros(fact.settled_micros),
                    list_micros: micros(fact.list_micros),
                    valuation: Some(match fact.valuation {
                        Valuation::ListPrice => ReceiptValuation::ListPrice,
                        Valuation::AllocatedFee => ReceiptValuation::AllocatedFee,
                        Valuation::Unknown => ReceiptValuation::Unknown,
                    }),
                    settlement: Some(if fact.settled_micros.is_some() {
                        ReceiptSettlement::Known
                    } else if fact.list_micros.is_some() {
                        ReceiptSettlement::Pending
                    } else {
                        ReceiptSettlement::Unknown
                    }),
                    catalog_revision: None,
                    capacity_basis: fact.capacity_basis.map(|basis| match basis {
                        CapacityClass::Subscription => ReceiptCapacityBasis::Subscription,
                        CapacityClass::ApiKey => ReceiptCapacityBasis::ApiKey,
                        CapacityClass::Overflow => ReceiptCapacityBasis::Overflow,
                        CapacityClass::Reserved => ReceiptCapacityBasis::Reserved,
                    }),
                    holder: fact.holder.clone(),
                };
                // Keep the producer's cost projection on the same mapping
                // function the receipt join uses. The wire document stores
                // the source values; this call prevents a second cost table.
                let _cost = record.cost();
                facts.push(record);
            }
        }
    }
    UsageRead {
        usage_generation: hv_contracts::ident::Generation(0),
        facts_through: document.facts_through,
        // The team document's facts count within the team's organization
        // scope (run-receipt/1 revision 2: the receipt carries it as
        // `facts_through.scope`); its id is a token, so it is a scope word.
        facts_scope: Name::new(document.team.as_str())
            .expect("a team id is a token and so a scope word"),
        facts,
    }
}

/// The reader's watermark rule (J9): a read at a higher `facts_through`
/// supersedes one at a lower watermark, an equal one changes nothing, and a
/// lower one is a store inconsistency, refused rather than averaged away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatermarkBackwards {
    /// The watermark already served or held.
    pub previous: u64,
    /// The lower one now offered.
    pub next: u64,
}

/// Whether `next` supersedes `previous` (`Ok(true)`), equals it
/// (`Ok(false)`), or moves backwards (refused).
pub fn advance_watermark(previous: Option<u64>, next: u64) -> Result<bool, WatermarkBackwards> {
    match previous {
        Some(previous) if next < previous => Err(WatermarkBackwards { previous, next }),
        Some(previous) => Ok(next > previous),
        None => Ok(true),
    }
}
