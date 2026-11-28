//! The team daily budget on the native route (team wave PR 6; owner
//! @hypervibe.throttle-runtime, BEY-7684; spec
//! `docs/implementation/inference/team-prs-5-8.md` section 2).
//!
//! A call whose principal speaks for a team ([`NativePrincipal::organization`],
//! the person the team server's remote listener introspected) passes the
//! team's budget authority after it is validated and rendered and **before any
//! upstream byte**: the composition root's [`TeamBudgetGate`] admits it,
//! holding the overflow lane's own conservative reservation for the rendered
//! body against the day's row, or refuses it. A refusal is the port's
//! `InferenceError::Capacity` with cause `budget` (or `pool` with the closed
//! detail `settings_revision_missing` when no settings revision applies) and
//! scope `team`, answered with HTTP 503 ([`CAPACITY_STATUS`]) and never 429,
//! with `Retry-After` only when the next UTC boundary resets the budget.
//!
//! The hold settles once ([`TeamHold`]): when the response stream ends, from
//! the attempts the serve loop recorded (a known cost, or the reserved micros
//! when the price or the record is unknown); at once when the serve loop
//! answered without a stream; and, when the caller hangs up, conservatively
//! at the reserved micros once anything was dispatched, never at zero. The
//! gate writes the call's usage facts and moves its burn in one transaction:
//! the request fact, and one attempt fact, cost basis unknown, for every
//! provider attempt that did not serve the call, keyed by the serve loop's
//! request id and the attempt's ordinal. So the attempts made before a
//! `Capacity` refusal that followed real provider attempts, and before a
//! caller's hang-up before the head, are recorded independent of any usage
//! sink (the #339 follow-up, Rocket! and Throttle); an admission refusal
//! makes no provider call and records none.
//!
//! A local person (Just me) has no organization and passes no team budget. A
//! team principal on a composition that mounted no gate is refused, fail
//! closed: overflow money for a team never moves without its authority.
//!
//! [`NativePrincipal::organization`]: super::NativePrincipal::organization

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, HeaderValue};
use axum::response::Response;
use futures_util::StreamExt as _;
use hv_contracts::ports::inference::{CapacityClass, InferenceRequest};
use hv_inference::store::fact::FactRow;
use hv_inference::store::is_canonical_uuid;
use hv_inference::team_budget::{
    cost_of, Basis, BudgetRefusal, BudgetRow, Cost, Coverage, Hold, ObservedAttempt,
};

use super::{NativeAttempt, NativeRouteContext, CAPACITY_STATUS};

/// The future a [`TeamBudgetGate`] method returns.
pub type GateFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The `source` of the usage facts a settlement writes.
pub const FACT_SOURCE: &str = "hv-inferenced";

/// The `Capacity` detail of a team principal on a composition without a
/// mounted budget gate (cause `pool`, scope `team`).
pub const GATE_UNMOUNTED_DETAIL: &str = "the team budget is not mounted on this composition";

/// Whether the catalogue publishes a model id: what a settings
/// revision's default model is checked against when it is applied.
pub type ModelListing = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// The team budget authority as the native route sees it. The composition
/// root implements it over hv-inference's store (`hv-inferenced`'s team
/// budget service): it reads the team settings by revision, records and
/// applies each new revision, and runs the store's admission and settlement
/// transactions.
pub trait TeamBudgetGate: Send + Sync + 'static {
    /// Admit one call of `organization_id` reserving `reserve_micros`, or
    /// refuse it before any debit. A new settings revision is recorded and
    /// applied first, its default model checked with `lists_model`.
    fn admit(
        &self,
        organization_id: &str,
        reserve_micros: u64,
        lists_model: ModelListing,
    ) -> GateFuture<'_, Result<Hold, BudgetRefusal>>;

    /// Admit an authenticated request and persist its budget decision.
    fn admit_request(
        &self,
        organization_id: &str,
        reserve_micros: u64,
        lists_model: ModelListing,
        _context: hv_inference::team_budget::AdmissionContext,
    ) -> GateFuture<'_, Result<Hold, BudgetRefusal>> {
        self.admit(organization_id, reserve_micros, lists_model)
    }

    /// Settle `hold` at `cost`: write `call`'s usage facts (the request fact
    /// and an attempt fact per provider attempt that did not serve it) and
    /// move the burn, in one transaction.
    fn settle(&self, hold: Hold, cost: Cost, call: SettledCall) -> GateFuture<'_, ()>;

    /// The doctor rows: the latest day of each organization this process
    /// admitted for.
    fn state(&self) -> GateFuture<'_, Vec<BudgetRow>>;
}

/// The gate a composition mounts on the native route's shared services.
#[derive(Clone)]
pub struct TeamBudgetMount(pub Arc<dyn TeamBudgetGate>);

impl std::fmt::Debug for TeamBudgetMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TeamBudgetMount")
    }
}

/// The capacity class of a campaign trial's fact when nothing recorded what
/// served the call (VIBE-3730): an API key's. A trial is admitted only
/// where no other kind of account can serve it
/// ([`super::trial_budget::subscription_can_serve`]), and the class does
/// not say which key.
pub const TRIAL_CAPACITY_CLASS: &str = "api_key";

/// One provider attempt the serve loop recorded for a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptRecord {
    /// The serve loop's request id.
    pub request_id: String,
    /// The attempt's number, from 1: the serve loop's ordinal plus one.
    pub number: u32,
    /// Its HTTP status; 0 when no response head arrived.
    pub status: u16,
    /// Dispatched on the overflow lane.
    pub paid: bool,
    /// It served the call: the 2xx body the route read
    /// ([`NativeAttempt::serves`]).
    pub serving: bool,
    /// Why it ended without serving, as the serve loop reported it:
    /// `http_<status>`, `timeout` or `transport` at the header stage,
    /// `replaced_before_content` for an attempt replaced before content.
    pub reason: Option<String>,
}

impl AttemptRecord {
    /// Whether it served the call.
    pub fn served(&self) -> bool {
        self.serving
    }

    /// The record of one attempt the serve loop recorded, numbered `number`.
    pub fn of(attempt: &NativeAttempt, number: u32) -> Self {
        let reason = attempt.header_stage.clone().or_else(|| {
            if attempt.parked {
                Some("replaced_before_content".to_owned())
            } else if attempt.serves() {
                None
            } else {
                Some(format!("http_{}", attempt.status))
            }
        });
        Self {
            request_id: attempt.request_id.clone(),
            number,
            status: attempt.status,
            paid: attempt.paid,
            serving: attempt.serves(),
            reason,
        }
    }

    /// The attempt fact's `source_event_id`: `<request id>/a<ordinal>`, the
    /// forwarder's key for the same attempt.
    pub fn event_id(&self) -> String {
        format!("{}/a{}", self.request_id, self.number.saturating_sub(1))
    }
}

/// The session a usage fact carries (VIBE-3690 member 3; rocket-review's
/// conditions S1 to S4): the request's `Attribution.session`, which is the
/// CALLER'S UNSIGNED WORD, kept only as canonical lowercase UUID text. Any
/// other text, a control character or an over-long value is not stored, so
/// the column's check never refuses the fact and nothing uncleaned is kept.
/// It feeds the session ledger and the conversation-to-project join only:
/// never a grant, a payer or a budget key (`BudgetKey::Session` is test-only
/// until a later member binds the session to something the service knows).
pub fn fact_session_id(
    attribution: &hv_contracts::ports::inference::Attribution,
) -> Option<String> {
    let text = attribution.session.as_deref()?;
    if text.len() > 36 {
        return None;
    }
    uuid::Uuid::try_parse(text)
        .ok()
        .map(|session| session.hyphenated().to_string())
}

/// What a settled call's usage facts carry besides its cost: the R5 join
/// keys (Throttle's request id and the engine's operation id), the turn key
/// for display, the model asked for, and the provider attempts the serve
/// loop recorded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettledCall {
    /// The serve loop's request id, once an attempt recorded one.
    pub request_id: Option<String>,
    /// The catalogue revision the request was admitted under.
    pub catalog_revision: Option<String>,
    /// The engine's operation id.
    pub operation_id: Option<String>,
    /// `Attribution.turn_key`: display and grouping only.
    pub turn_key: Option<String>,
    /// The commission id that keys the run ledger across resumed attempts.
    pub commission_id: Option<String>,
    /// The request's session, as [`fact_session_id`] keeps it: the caller's
    /// unsigned word, canonical UUID text or none (VIBE-3690 member 3).
    pub session_id: Option<String>,
    /// The model the request named.
    pub model: Option<String>,
    /// Every provider attempt the serve loop recorded, in order.
    pub attempts: Vec<AttemptRecord>,
    /// A campaign trial's call (VIBE-3730): `commission_id` is the trial's
    /// ledger key, assigned by the server, and an unknown cost is written
    /// as an estimate at the hold's reserved micros, the call's worst case,
    /// so the trial's ledger counts it.
    pub trial: bool,
    /// The capacity the serve loop's record names for the call: its serving
    /// attempt's, else its last attempt's; `None` when no attempt was
    /// recorded. A fact whose cost has no basis takes its capacity from
    /// here.
    pub capacity: Option<CapacityClass>,
}

impl SettledCall {
    /// The call `request` makes.
    pub fn of(request: &InferenceRequest) -> Self {
        let operation_id = request.operation_id.as_str();
        Self {
            request_id: None,
            catalog_revision: Some(format!("{:013x}", request.catalog_revision.0)),
            operation_id: is_canonical_uuid(operation_id).then(|| operation_id.to_owned()),
            turn_key: request.attribution.turn_key.clone(),
            commission_id: request
                .attribution
                .commission
                .as_ref()
                .map(|id| id.as_str().to_owned()),
            session_id: fact_session_id(&request.attribution),
            model: Some(request.model.model.as_str().to_owned()),
            attempts: Vec::new(),
            trial: false,
            capacity: None,
        }
    }

    /// Every usage fact a settlement of `hold` at `cost` writes: the request
    /// fact ([`SettledCall::fact`]), then one attempt fact for each recorded
    /// attempt that did not serve the call ([`SettledCall::attempt_fact`]).
    pub fn facts(
        &self,
        hold: &Hold,
        cost: &Cost,
        deployment_id: &str,
        now_ms: u64,
    ) -> Vec<FactRow> {
        let mut facts: Vec<FactRow> = self
            .fact(hold, cost, deployment_id, now_ms)
            .into_iter()
            .collect();
        facts.extend(
            self.attempts
                .iter()
                .filter(|attempt| !attempt.served())
                .map(|attempt| self.attempt_fact(attempt, hold, deployment_id, now_ms)),
        );
        facts
    }

    /// The attempt fact of a provider attempt that did not serve the call: a
    /// `refusal` row keyed `<request id>/a<ordinal>`, with its number and
    /// status, and cost basis unknown (no basis, no cost): never free.
    pub fn attempt_fact(
        &self,
        attempt: &AttemptRecord,
        hold: &Hold,
        deployment_id: &str,
        now_ms: u64,
    ) -> FactRow {
        let id = uuid::Uuid::new_v4().to_string();
        let occurred_at_us = i64::try_from(now_ms)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000);
        let mut fact = FactRow::new(
            &id,
            occurred_at_us,
            deployment_id,
            &hold.organization_id,
            "refusal",
            FACT_SOURCE,
            &attempt.event_id(),
        );
        fact.catalog_revision = self.catalog_revision.clone();
        fact.team_id = Some(hold.organization_id.clone());
        fact.provider = Some("anthropic".to_owned());
        fact.model = self.model.clone();
        fact.attempt = i32::try_from(attempt.number).ok();
        fact.http_status = i16::try_from(attempt.status)
            .ok()
            .filter(|status| *status != 0);
        fact.refusal_reason = Some(
            attempt
                .reason
                .clone()
                .unwrap_or_else(|| format!("http_{}", attempt.status)),
        );
        let (lane, capacity_class) = if attempt.paid {
            ("paid", "overflow")
        } else {
            ("subscription", "subscription")
        };
        fact.lane = Some(lane.to_owned());
        fact.capacity_class = Some(capacity_class.to_owned());
        fact.turn_key = self.turn_key.clone();
        fact.commission_id = self.commission_id.clone();
        // The caller's unsigned word (VIBE-3690 member 3): kept for the
        // session ledger and the project join, never for a grant or a payer.
        fact.session_id = self.session_id.clone();
        fact.request_id =
            is_canonical_uuid(&attempt.request_id).then(|| attempt.request_id.clone());
        // Its cost basis is unknown and never settles: no quota observation
        // values it (L24 A09/A10).
        fact.settlement_coverage = Some(Coverage::Unknown.wire().to_owned());
        fact.operation_id = self.operation_id.clone();
        fact
    }

    /// The usage fact a settlement of `hold` at `cost` writes, or `None` when
    /// nothing was attempted (a known zero with no basis: the call was
    /// answered before any attempt). The fact carries both join keys, the
    /// basis and the cost the settlement knows (an unknown cost stays NULL,
    /// never zero), the turn key, and no commission until the port carries
    /// one.
    pub fn fact(
        &self,
        hold: &Hold,
        cost: &Cost,
        deployment_id: &str,
        now_ms: u64,
    ) -> Option<FactRow> {
        if *cost
            == (Cost::Known {
                micros: 0,
                basis: None,
            })
        {
            return None;
        }
        let id = uuid::Uuid::new_v4().to_string();
        let occurred_at_us = i64::try_from(now_ms)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000);
        let mut fact = FactRow::new(
            &id,
            occurred_at_us,
            deployment_id,
            &hold.organization_id,
            "request",
            FACT_SOURCE,
            &id,
        );
        // On the team server the team is the organization.
        fact.catalog_revision = self.catalog_revision.clone();
        fact.team_id = Some(hold.organization_id.clone());
        fact.provider = Some("anthropic".to_owned());
        fact.model = self.model.clone();
        let (lane, capacity_class) = match cost.basis() {
            // A trial's metered call that an API key served outside the
            // paid lane: priced at list, and the fact says what served it.
            // No lane: `paid` names the overflow lane, which did not serve.
            Some(Basis::OverflowListPrice)
                if self.trial && self.capacity == Some(CapacityClass::ApiKey) =>
            {
                (None, Some(TRIAL_CAPACITY_CLASS))
            }
            Some(Basis::OverflowListPrice) => (Some("paid"), Some("overflow")),
            Some(Basis::Subscription) => (Some("subscription"), Some("subscription")),
            // A trial's fact always states a capacity: it states an amount
            // (its worst case), and the team usage read refuses a window
            // that holds a fact with an amount and no capacity. It is the
            // recorded attempt's. With none recorded it is an API key's and
            // names no lane: the trial's gate admits a call only where no
            // other kind of account can serve it, and nothing recorded
            // which key was asked.
            None if self.trial => match self.capacity {
                Some(CapacityClass::Overflow) => (Some("paid"), Some("overflow")),
                Some(CapacityClass::Subscription) => (Some("subscription"), Some("subscription")),
                Some(CapacityClass::Reserved) => (None, Some("reserved")),
                Some(CapacityClass::ApiKey) | None => (None, Some(TRIAL_CAPACITY_CLASS)),
            },
            // A call that is no trial's states the capacity its attempt
            // recorded too (the writer's half of VIBE-3752), and no amount:
            // its cost stays unknown, never a worst case. With no attempt
            // recorded nothing is known of what served it, and the fact
            // states nothing, which the usage read shows as an unknown line.
            None => match self.capacity {
                Some(CapacityClass::Overflow) => (Some("paid"), Some("overflow")),
                Some(CapacityClass::Subscription) => (Some("subscription"), Some("subscription")),
                Some(CapacityClass::Reserved) => (None, Some("reserved")),
                Some(CapacityClass::ApiKey) => (None, Some(TRIAL_CAPACITY_CLASS)),
                None => (None, None),
            },
        };
        fact.lane = lane.map(str::to_owned);
        fact.capacity_class = capacity_class.map(str::to_owned);
        fact.basis = cost.basis().map(|basis| basis.wire().to_owned());
        fact.settled_cost_micros = cost.fact_cost_micros();
        // A trial's unknown cost is counted at its worst case: the ledger
        // sums a fact with no settled cost by its list cost.
        if self.trial && *cost == Cost::Unknown {
            fact.list_cost_micros = Some(i64::try_from(hold.reserved_micros).unwrap_or(i64::MAX));
        }
        fact.settlement_coverage = Some(cost.coverage().wire().to_owned());
        fact.turn_key = self.turn_key.clone();
        fact.commission_id = self.commission_id.clone();
        // The caller's unsigned word (VIBE-3690 member 3): kept for the
        // session ledger and the project join, never for a grant or a payer.
        fact.session_id = self.session_id.clone();
        fact.request_id = self
            .request_id
            .clone()
            .filter(|request_id| is_canonical_uuid(request_id));
        fact.operation_id = self.operation_id.clone();
        Some(fact)
    }
}

/// Whether the inference catalogue document publishes this exact model id.
/// An alias or an enabled internal row omitted from that document does not
/// qualify as `inference.team.default_model`.
pub fn catalog_lists(catalog: &crate::model_catalog::CachedCatalog, model: &str) -> bool {
    catalog
        .inference_catalog_body()
        .and_then(|body| {
            serde_json::from_slice::<hv_contracts::ports::inference::CatalogDocument>(&body).ok()
        })
        .is_some_and(|document| document_lists(&document, model))
}

/// The exact id check used when applying a team settings revision.
fn document_lists(document: &hv_contracts::ports::inference::CatalogDocument, model: &str) -> bool {
    document
        .models
        .iter()
        .any(|entry| entry.model.model.as_str() == model)
}

/// A recorded attempt as the budget sees it: settled micros only when the
/// serve loop settled it exactly or conservatively.
pub fn observed(attempt: &NativeAttempt) -> ObservedAttempt {
    use crate::inference_outcome::SettlementStatus as Observed;
    ObservedAttempt {
        paid: attempt.paid,
        served: attempt.serves(),
        settled_micros: match attempt.settlement {
            Observed::Exact | Observed::Conservative => attempt.settled_micros,
            _ => None,
        },
    }
}

/// An admitted call's hold, settled exactly once: by [`TeamHold::settle`], or
/// when dropped (the caller hung up), at the reserved micros once the call
/// was dispatched and at zero before.
pub struct TeamHold {
    gate: Arc<dyn TeamBudgetGate>,
    hold: Option<Hold>,
    context: Arc<NativeRouteContext>,
    call: SettledCall,
    dispatched: bool,
    /// A campaign trial's reservation, given back once this hold's
    /// settlement has written the call's fact.
    trial: Option<super::trial_budget::TrialHold>,
}

impl std::fmt::Debug for TeamHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TeamHold")
            .field("hold", &self.hold)
            .field("call", &self.call)
            .field("dispatched", &self.dispatched)
            .finish_non_exhaustive()
    }
}

impl TeamHold {
    /// The hold `gate` admitted for a call whose serve loop records into
    /// `context`.
    pub fn new(
        gate: Arc<dyn TeamBudgetGate>,
        hold: Hold,
        context: Arc<NativeRouteContext>,
        call: SettledCall,
    ) -> Self {
        Self {
            gate,
            hold: Some(hold),
            context,
            call,
            dispatched: false,
            trial: None,
        }
    }

    /// The hold of the route's call: [`Self::new`], then [`Self::for_trial`]
    /// with the trial gate's reservation (none for a call that is no
    /// trial's). The handler builds its hold through this one call.
    pub fn of_call(
        gate: Arc<dyn TeamBudgetGate>,
        hold: Hold,
        context: Arc<NativeRouteContext>,
        call: SettledCall,
        trial: Option<super::trial_budget::TrialHold>,
    ) -> Self {
        Self::new(gate, hold, context, call).for_trial(trial)
    }

    /// This hold as a campaign trial's, when `trial` is its reservation: a
    /// cost the team path cannot price is unknown
    /// ([`super::trial_budget::cost`]) and is written at the hold's reserved
    /// micros; and the reservation is kept until the settlement has written
    /// the fact. The fact's key is the request's commission, which the route
    /// has already replaced by the trial's ledger key
    /// ([`super::trial_budget::claim`]).
    #[must_use]
    pub fn for_trial(mut self, trial: Option<super::trial_budget::TrialHold>) -> Self {
        self.call.trial = trial.is_some();
        self.trial = trial;
        self
    }

    /// A trial's fact carries the call's request id even when the serve
    /// loop recorded no attempt (the caller went away before any): the
    /// trial's gate reads a served record with no fact of its id as a call
    /// a stop cut.
    fn trial_request_id(&self) -> Option<String> {
        self.trial
            .as_ref()
            .map(|_| self.context.identity.request_id.clone())
    }

    /// The hold.
    pub fn hold(&self) -> Option<&Hold> {
        self.hold.as_ref()
    }

    /// The call is about to be dispatched: from here a drop is unknown.
    pub fn dispatching(&mut self) {
        self.dispatched = true;
    }

    /// What the serve loop recorded: each attempt's money, whether a serving
    /// attempt was recorded, the request id the request fact takes, and each
    /// attempt's record.
    fn recorded(&self) -> Recorded {
        let attempts = self.context.attempts.lock().clone();
        let serving = attempts.iter().rev().find(|attempt| attempt.serves());
        let request_id = serving
            .or_else(|| attempts.last())
            .map(|attempt| attempt.request_id.clone())
            .filter(|request_id| !request_id.is_empty());
        let records = attempts
            .iter()
            .enumerate()
            .map(|(index, attempt)| {
                let number = if attempt.upstream_attempt == 0 {
                    u32::try_from(index + 1).unwrap_or(u32::MAX)
                } else {
                    u32::from(attempt.upstream_attempt)
                };
                AttemptRecord::of(attempt, number)
            })
            .collect();
        Recorded {
            money: attempts.iter().map(observed).collect(),
            served: serving.is_some(),
            request_id,
            records,
            capacity: serving
                .or_else(|| attempts.last())
                .map(NativeAttempt::capacity_class),
        }
    }

    /// Settle now, from what the serve loop recorded. `answered` says the
    /// serve loop answered the call without a stream, so its record is
    /// whole; otherwise the record is whole only once the serving attempt is
    /// in it. A campaign trial's reservation goes back as soon as the
    /// settlement has written the call's fact.
    pub async fn settle(self, answered: bool) {
        drop(self.settle_keeping_trial(answered).await);
    }

    /// [`Self::settle`], keeping a campaign trial's reservation: the caller
    /// gives it back by dropping the answer, after the call's claim is
    /// closed (VIBE-3831, the reader's P1). Until then the reservation counts
    /// the call against the trial and its campaign, so a sibling trial
    /// admitted between the settlement and the claim's close never meets the
    /// call as one a stop cut. If the settlement is cut short (the caller
    /// went away), the reservation goes back with this hold while the claim
    /// stays open, and siblings count the call at its hold: too high, never
    /// too low.
    pub async fn settle_keeping_trial(mut self, answered: bool) -> SettledTrial {
        let Some(hold) = self.hold.take() else {
            return SettledTrial::none();
        };
        let recorded = self.recorded();
        let mut cost = cost_of(&recorded.money, recorded.served || answered);
        if self.trial.is_some() {
            cost = super::trial_budget::cost(cost, &self.context.attempts.lock());
        }
        let mut call = std::mem::take(&mut self.call);
        call.request_id = recorded.request_id.or_else(|| self.trial_request_id());
        call.attempts = recorded.records;
        call.capacity = recorded.capacity;
        let fact_expected = fact_owed(&cost);
        self.gate.settle(hold, cost, call).await;
        // The trial's reservation goes back once the fact is written, when
        // the caller drops the answer.
        SettledTrial {
            trial: self.trial.take(),
            fact_expected,
        }
    }
}

/// A campaign trial's reservation after its call's settlement has run:
/// dropping it gives the reservation back ([`TrialHold::settled`]), unless
/// a fact was owed and the store holds none.
///
/// [`TrialHold::settled`]: super::trial_budget::TrialHold::settled
#[must_use = "dropping it gives the trial's reservation back at once"]
pub struct SettledTrial {
    trial: Option<super::trial_budget::TrialHold>,
    fact_expected: bool,
}

impl SettledTrial {
    fn none() -> Self {
        Self {
            trial: None,
            fact_expected: false,
        }
    }
}

impl Drop for SettledTrial {
    fn drop(&mut self) {
        if let Some(trial) = self.trial.take() {
            trial.settled(self.fact_expected);
        }
    }
}

/// Whether a settlement at `cost` writes the call's request fact
/// ([`SettledCall::fact`]): every cost but the known zero of a call nothing
/// was attempted for.
fn fact_owed(cost: &Cost) -> bool {
    *cost
        != (Cost::Known {
            micros: 0,
            basis: None,
        })
}

/// What [`TeamHold`] reads from the serve loop's record of a call.
struct Recorded {
    money: Vec<ObservedAttempt>,
    served: bool,
    request_id: Option<String>,
    records: Vec<AttemptRecord>,
    /// The serving attempt's capacity, else the last attempt's.
    capacity: Option<CapacityClass>,
}

impl Drop for TeamHold {
    fn drop(&mut self) {
        let Some(hold) = self.hold.take() else {
            return;
        };
        let recorded = self.recorded();
        let cost = if self.dispatched {
            Cost::Unknown
        } else {
            Cost::Known {
                micros: 0,
                basis: None,
            }
        };
        let mut call = std::mem::take(&mut self.call);
        call.request_id = recorded.request_id.or_else(|| self.trial_request_id());
        call.attempts = recorded.records;
        call.capacity = recorded.capacity;
        let gate = self.gate.clone();
        // A trial's reservation is kept until the settlement has written.
        let trial = self.trial.take();
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let _detached = runtime.spawn(async move {
                    let fact_expected = fact_owed(&cost);
                    gate.settle(hold, cost, call).await;
                    if let Some(trial) = trial {
                        trial.settled(fact_expected);
                    }
                });
            }
            Err(_) => tracing::warn!(
                organization = %hold.organization_id,
                day = %hold.utc_day,
                reserved_micros = hold.reserved_micros,
                "a team budget hold was dropped outside a runtime; it stays held and counts against its day"
            ),
        }
    }
}

/// `response` with its body's end settling `hold`: after the last line, the
/// serve loop has recorded the serving attempt (or the record stays
/// incomplete and the cost unknown). A body dropped early drops the hold,
/// which settles at the reserved micros.
pub fn settle_when_body_ends(response: Response, hold: TeamHold) -> Response {
    let (parts, body) = response.into_parts();
    let mut data = body.into_data_stream();
    let stream = async_stream::stream! {
        while let Some(chunk) = data.next().await {
            yield chunk;
        }
        hold.settle(false).await;
    };
    Response::from_parts(parts, Body::from_stream(stream))
}

/// A refused admission as a response: [`CAPACITY_STATUS`] (503, never 429),
/// the port's `InferenceError::Capacity` as the body, and `Retry-After` in
/// seconds only when the refusal knows when the budget resets.
pub fn refusal_response(refusal: &BudgetRefusal) -> Response {
    let body = serde_json::to_vec(&refusal.error()).unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = CAPACITY_STATUS;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(ms) = refusal.retry_after_ms {
        let seconds = ms.div_ceil(1_000).max(1);
        if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
    }
    response
}

/// The doctor row `inference.team-budget`: each organization's latest day,
/// with its budget, burn, held micros and the next UTC boundary.
pub fn doctor_verdict(rows: &[BudgetRow], now_ms: u64) -> (bool, String) {
    hv_inference::team_budget::doctor_verdict(rows, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_contracts::ports::inference::{CapacityCause, CapacityScope, InferenceError};
    use hv_inference::team_budget::{BudgetRefusalKind, MS_PER_DAY};

    const ORG: &str = "22222222-2222-4222-8222-222222222222";

    fn catalogue_with_alias() -> hv_contracts::ports::inference::CatalogDocument {
        let mut document: hv_contracts::ports::inference::CatalogDocument =
            serde_json::from_str(include_str!(
                "../../../hv-contracts/tests/fixtures/ports/inference/catalog.capabilities.json"
            ))
            .unwrap();
        let mut models = document.models.into_inner();
        models[0].aliases =
            hv_contracts::ident::BoundedVec::new(vec![hv_contracts::ident::Name::new(
                "alias-only",
            )
            .unwrap()])
            .unwrap();
        document.models = hv_contracts::ident::BoundedVec::new(models).unwrap();
        document
    }

    fn assert_catalogue_ids(
        lists: impl Fn(&hv_contracts::ports::inference::CatalogDocument, &str) -> bool,
    ) {
        let document = catalogue_with_alias();
        assert!(lists(&document, document.models[0].model.model.as_str()));
        assert!(
            !lists(&document, "alias-only"),
            "an alias is not a published model id"
        );
        assert!(!lists(&document, "unknown-model"));
    }

    #[test]
    fn a_default_model_must_be_a_published_id_never_an_alias() {
        assert_catalogue_ids(document_lists);
    }

    #[test]
    fn sabotage_accepting_aliases_turns_the_default_model_check_red() {
        let caught = std::panic::catch_unwind(|| {
            assert_catalogue_ids(|document, model| {
                document_lists(document, model)
                    || document
                        .models
                        .iter()
                        .any(|entry| entry.aliases.iter().any(|alias| alias.as_str() == model))
            })
        });
        assert!(
            caught.is_err(),
            "the check must see an alias admitted as an id"
        );
    }

    fn hold() -> Hold {
        Hold {
            organization_id: ORG.to_owned(),
            pool: "overflow".to_owned(),
            kind: "daily".to_owned(),
            utc_day: "1970-01-01".to_owned(),
            reserved_micros: 700,
            settings_revision: 3,
        }
    }

    #[tokio::test]
    async fn a_team_budget_refusal_is_503_with_cause_budget_and_scope_team_never_429() {
        let refusal = BudgetRefusal {
            kind: BudgetRefusalKind::Spent,
            organization_id: ORG.to_owned(),
            utc_day: "1970-01-01".to_owned(),
            retry_after_ms: Some(MS_PER_DAY - 1_500),
            detail: hv_inference::team_budget::BUDGET_SPENT_DETAIL.to_owned(),
            settings_revision: Some(3),
        };
        let response = refusal_response(&refusal);
        assert_eq!(response.status().as_u16(), 503);
        assert_eq!(
            response.headers()[header::RETRY_AFTER],
            ((MS_PER_DAY - 1_500).div_ceil(1_000)).to_string()
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        match serde_json::from_slice::<InferenceError>(&body).expect("the port's error") {
            InferenceError::Capacity {
                cause,
                scope,
                retry_after_ms,
                ..
            } => {
                assert_eq!(cause, CapacityCause::Budget);
                assert_eq!(scope, CapacityScope::Team);
                assert_eq!(retry_after_ms, Some(MS_PER_DAY - 1_500));
            }
            other => panic!("{other:?}"),
        }
        // No boundary known: no header and no member, never "now".
        let unknown = BudgetRefusal {
            retry_after_ms: None,
            ..refusal
        };
        let response = refusal_response(&unknown);
        assert_eq!(response.status().as_u16(), 503);
        assert!(response.headers().get(header::RETRY_AFTER).is_none());
    }

    /// The analytics session fill (coordinator's ruling on VIBE-3690's
    /// member 3; rocket-review's conditions S1 to S4): a settled call's fact
    /// carries the request's session, the caller's unsigned word, only as a
    /// canonical lowercase UUID. Any other text, a control character or an
    /// over-long value is not stored, so the column's check never refuses the
    /// fact and nothing uncleaned is kept.
    #[test]
    fn a_settled_fact_carries_the_requests_session_only_as_a_canonical_uuid() {
        use hv_contracts::ident::{BoundedVec, Content, Name, OperationId};
        use hv_contracts::ports::inference::{
            Attribution, CatalogRevision, PromptMessage, PromptRole, Provenance, RequestControls,
            Substitution,
        };
        let request = |session: Option<String>| InferenceRequest {
            operation_id: OperationId::new("01890a5d-ac96-774b-bcce-b302099a8057").unwrap(),
            request_class: hv_contracts::model::RequestClass::Main,
            model: hv_contracts::model::ModelRef {
                pool: Name::new("claude").unwrap(),
                model: Name::new("claude-sonnet-4-6").unwrap(),
                effort: None,
            },
            messages: vec![PromptMessage::from_text(
                PromptRole::User,
                Content::new("a question").unwrap(),
                Provenance::Human,
            )]
            .try_into()
            .unwrap(),
            tools: BoundedVec::empty(),
            attribution: Attribution {
                session,
                ..Attribution::default()
            },
            cache_intent: None,
            substitution: Substitution::None,
            reasoning_scope: None,
            deadline_unix_ms: None,
            controls: RequestControls::default(),
            catalog_revision: CatalogRevision(1),
            session: None,
            run_budget: None,
        };
        let deployment = "11111111-1111-4111-8111-111111111111";
        for (session, stored) in [
            (
                Some("0B9D1C2E-5A6F-4C3D-9E8F-001122334455".to_owned()),
                Some("0b9d1c2e-5a6f-4c3d-9e8f-001122334455"),
            ),
            (
                Some("0b9d1c2e-5a6f-4c3d-9e8f-001122334455".to_owned()),
                Some("0b9d1c2e-5a6f-4c3d-9e8f-001122334455"),
            ),
            (Some("not a session \u{1b}[2J".to_owned()), None),
            (Some("x".repeat(5000)), None),
            (None, None),
        ] {
            let fact = SettledCall::of(&request(session.clone()))
                .fact(&hold(), &Cost::Unknown, deployment, 5)
                .expect("a fact");
            assert_eq!(
                fact.session_id.as_deref(),
                stored,
                "OBSERVED the fact's session {:?} for the request's {:?}; EXPECTED {stored:?}",
                fact.session_id,
                session
                    .as_deref()
                    .map(|text| text.chars().take(40).collect::<String>())
            );
        }
    }

    #[test]
    fn a_settled_fact_carries_both_join_keys_and_never_a_zero_for_an_unknown() {
        let call = SettledCall {
            request_id: Some("0b9d1c2e-5a6f-4c3d-9e8f-001122334455".to_owned()),
            operation_id: Some("01890a5d-ac96-774b-bcce-b302099a8057".to_owned()),
            turn_key: Some("turn-9".to_owned()),
            model: Some("claude-sonnet-4-6".to_owned()),
            attempts: Vec::new(),
            ..SettledCall::default()
        };
        let deployment = "11111111-1111-4111-8111-111111111111";
        let unknown = call
            .fact(&hold(), &Cost::Unknown, deployment, 5)
            .expect("a fact");
        assert_eq!(unknown.basis, None);
        assert_eq!(unknown.settled_cost_micros, None, "unknown is never zero");
        assert_eq!(unknown.request_id, call.request_id);
        assert_eq!(unknown.operation_id, call.operation_id);
        assert_eq!(unknown.turn_key.as_deref(), Some("turn-9"));
        assert_eq!(unknown.commission, None);
        let paid = call
            .fact(
                &hold(),
                &Cost::Known {
                    micros: 420,
                    basis: Some(Basis::OverflowListPrice),
                },
                deployment,
                5,
            )
            .expect("a fact");
        assert_eq!(paid.basis.as_deref(), Some("overflow_list_price"));
        assert_eq!(paid.settled_cost_micros, Some(420));
        assert_eq!(paid.lane.as_deref(), Some("paid"));
        assert_eq!(paid.capacity_class.as_deref(), Some("overflow"));
        let nothing = call.fact(
            &hold(),
            &Cost::Known {
                micros: 0,
                basis: None,
            },
            deployment,
            5,
        );
        assert!(nothing.is_none(), "nothing attempted, no fact");
        let not_a_uuid = SettledCall {
            request_id: Some("req-1".to_owned()),
            ..call
        };
        let fact = not_a_uuid
            .fact(&hold(), &Cost::Unknown, deployment, 5)
            .expect("a fact");
        assert_eq!(
            fact.request_id, None,
            "a non-uuid request id is not a join key"
        );
    }

    // The provider attempts a call made before a `Capacity` refusal that
    // followed real attempts, and before a caller's hang-up before the head,
    // are recorded as attempt facts with cost basis unknown, under the serve
    // loop's request id (the #339 follow-up, Rocket! and Throttle).

    use std::collections::HashMap;
    use std::time::Duration;

    use hv_contracts::ports::inference::{Attribution, ControlsReceipt};

    const REQUEST: &str = "0b9d1c2e-5a6f-4c3d-9e8f-001122334455";
    const DEPLOYMENT: &str = "11111111-1111-4111-8111-111111111111";

    #[derive(Default)]
    struct RecordingGate {
        settled: parking_lot::Mutex<Vec<(Hold, Cost, SettledCall)>>,
        settled_once: tokio::sync::Notify,
    }

    impl TeamBudgetGate for RecordingGate {
        fn admit(
            &self,
            _organization_id: &str,
            _reserve_micros: u64,
            _lists_model: ModelListing,
        ) -> GateFuture<'_, Result<Hold, BudgetRefusal>> {
            Box::pin(async { Ok(hold()) })
        }

        fn settle(&self, hold: Hold, cost: Cost, call: SettledCall) -> GateFuture<'_, ()> {
            Box::pin(async move {
                self.settled.lock().push((hold, cost, call));
                self.settled_once.notify_one();
            })
        }

        fn state(&self) -> GateFuture<'_, Vec<BudgetRow>> {
            Box::pin(async { Vec::new() })
        }
    }

    fn context() -> Arc<NativeRouteContext> {
        Arc::new(bare_context())
    }

    fn bare_context() -> NativeRouteContext {
        NativeRouteContext::new(
            ControlsReceipt::default(),
            HashMap::new(),
            None,
            super::super::NativeIdentity {
                operation_id: REQUEST.to_owned(),
                request_id: REQUEST.to_owned(),
                request_class: "main".to_owned(),
                principal: "local:1000".to_owned(),
                organization: None,
                attribution: Attribution::default(),
                payload_digest:
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                        .to_owned(),
                catalog_revision: String::new(),
            },
        )
    }

    /// The serve loop's record of one provider attempt that ended at the
    /// header stage with `status` (BEY-7675's report to the route).
    fn header_stage(context: &NativeRouteContext, attempt: u16, status: u16, paid: bool) {
        context.observe_header_stage(
            &super::super::HeaderStageEnd {
                request_id: REQUEST,
                attempt_ordinal: usize::from(attempt) - 1,
                account: "acct-1",
                paid,
                model: "claude-sonnet-4-6",
                status: Some(status),
                timed_out: false,
                started_ms: 1,
            },
            2,
        );
    }

    fn call() -> SettledCall {
        SettledCall {
            operation_id: Some("01890a5d-ac96-774b-bcce-b302099a8057".to_owned()),
            model: Some("claude-sonnet-4-6".to_owned()),
            ..SettledCall::default()
        }
    }

    /// The attempt facts a settlement writes: one per provider attempt that
    /// did not serve the call, keyed `<request id>/a<ordinal>`, its cost
    /// unknown (no basis, no cost), under the serve loop's request id.
    fn attempt_facts(call: &SettledCall, cost: &Cost) -> Vec<FactRow> {
        call.facts(&hold(), cost, DEPLOYMENT, 5)
            .into_iter()
            .filter(|fact| fact.kind == "refusal")
            .collect()
    }

    fn assert_unknown_attempt_facts(facts: &[FactRow], statuses: &[u16]) {
        assert_eq!(facts.len(), statuses.len(), "{facts:?}");
        for (index, (fact, status)) in facts.iter().zip(statuses).enumerate() {
            assert_eq!(fact.source_event_id, format!("{REQUEST}/a{index}"));
            assert_eq!(fact.attempt, Some(i32::try_from(index + 1).unwrap()));
            assert_eq!(fact.http_status, Some(i16::try_from(*status).unwrap()));
            assert_eq!(fact.request_id.as_deref(), Some(REQUEST));
            assert_eq!(
                fact.operation_id.as_deref(),
                Some("01890a5d-ac96-774b-bcce-b302099a8057")
            );
            assert_eq!(fact.basis, None, "the attempt's cost basis is unknown");
            assert_eq!(fact.settled_cost_micros, None, "never free");
            assert_eq!(fact.settlement_coverage.as_deref(), Some("unknown"));
        }
    }

    #[tokio::test]
    async fn provider_attempts_before_a_capacity_refusal_are_recorded_as_unknown_cost_attempt_facts(
    ) {
        let gate = Arc::new(RecordingGate::default());
        let context = context();
        let mut held = TeamHold::new(gate.clone(), hold(), context.clone(), call());
        held.dispatching();
        // Two provider 429s, then the serve loop's own capacity refusal.
        header_stage(&context, 1, 429, false);
        header_stage(&context, 2, 429, true);
        held.settle(true).await;
        let settled = gate.settled.lock().clone();
        assert_eq!(settled.len(), 1, "one settlement");
        let (_, cost, call) = &settled[0];
        assert_eq!(*cost, Cost::Unknown, "a paid attempt without a price");
        assert_eq!(call.request_id.as_deref(), Some(REQUEST));
        assert_unknown_attempt_facts(&attempt_facts(call, cost), &[429, 429]);
    }

    /// The twin: a settlement that kept only the serving attempt's record
    /// would drop both provider attempts, and the attempt-fact check sees it.
    #[tokio::test]
    async fn sabotage_dropping_the_attempts_before_a_capacity_refusal_turns_the_test_red() {
        let gate = Arc::new(RecordingGate::default());
        let context = context();
        let held = TeamHold::new(gate.clone(), hold(), context.clone(), call());
        header_stage(&context, 1, 429, false);
        header_stage(&context, 2, 429, true);
        held.settle(true).await;
        let (_, cost, mut call) = gate.settled.lock()[0].clone();
        call.attempts.retain(AttemptRecord::served);
        let facts = attempt_facts(&call, &cost);
        let caught = std::panic::catch_unwind(|| assert_unknown_attempt_facts(&facts, &[429, 429]));
        assert!(caught.is_err(), "the check must see the dropped attempts");
    }

    #[tokio::test]
    async fn provider_attempts_before_a_hang_up_before_the_head_are_recorded_as_unknown_cost_attempt_facts(
    ) {
        let gate = Arc::new(RecordingGate::default());
        let context = context();
        let mut held = TeamHold::new(gate.clone(), hold(), context.clone(), call());
        held.dispatching();
        header_stage(&context, 1, 529, false);
        // The caller hangs up before the head: the handler's future drops
        // the hold, which settles from a spawned task.
        drop(held);
        tokio::time::timeout(Duration::from_secs(5), gate.settled_once.notified())
            .await
            .expect("the dropped hold settles");
        let settled = gate.settled.lock().clone();
        let (hold, cost, call) = &settled[0];
        assert_eq!(*cost, Cost::Unknown, "a dispatched call's cost is unknown");
        assert_eq!(
            cost.burn_micros(hold),
            hold.reserved_micros,
            "booked at the reserved micros"
        );
        assert_unknown_attempt_facts(&attempt_facts(call, cost), &[529]);
    }

    /// The twin: a drop that settled as if nothing had been dispatched would
    /// book zero and record no attempt.
    #[tokio::test]
    async fn sabotage_settling_a_hang_up_as_undispatched_turns_the_test_red() {
        let gate = Arc::new(RecordingGate::default());
        let context = context();
        // Never marked dispatching: the drop path a sabotaged handler takes.
        let held = TeamHold::new(gate.clone(), hold(), context.clone(), call());
        header_stage(&context, 1, 529, false);
        drop(held);
        tokio::time::timeout(Duration::from_secs(5), gate.settled_once.notified())
            .await
            .expect("the dropped hold settles");
        let (hold, cost, _) = gate.settled.lock()[0].clone();
        assert_ne!(
            cost.burn_micros(&hold),
            hold.reserved_micros,
            "an undispatched drop books zero: the hang-up test's assert would go red"
        );
    }

    /// The team hold hands the settlement the capacity the serve loop
    /// recorded for the call: its attempt's class, and none when no attempt
    /// was recorded.
    #[tokio::test]
    async fn a_settled_call_carries_the_capacity_its_attempt_recorded() {
        let cases: [(&str, Option<bool>, bool, Option<CapacityClass>); 4] = [
            (
                "the paid lane",
                Some(true),
                false,
                Some(CapacityClass::Overflow),
            ),
            (
                "an API-key account",
                Some(false),
                true,
                Some(CapacityClass::ApiKey),
            ),
            (
                "a subscription account",
                Some(false),
                false,
                Some(CapacityClass::Subscription),
            ),
            ("no attempt", None, false, None),
        ];
        for (what, attempt_paid, api_key_account, capacity) in cases {
            let gate = Arc::new(RecordingGate::default());
            let mut context = bare_context();
            if api_key_account {
                context = context
                    .with_api_key_accounts(std::collections::HashSet::from(["acct-1".to_owned()]));
            }
            let context = Arc::new(context);
            let mut held = TeamHold::new(gate.clone(), hold(), context.clone(), call());
            held.dispatching();
            if let Some(paid) = attempt_paid {
                header_stage(&context, 1, 529, paid);
            }
            // The caller hangs up: the cost is unknown.
            drop(held);
            tokio::time::timeout(Duration::from_secs(5), gate.settled_once.notified())
                .await
                .expect("the dropped hold settles");
            let (_, cost, call) = gate.settled.lock()[0].clone();
            assert_eq!(cost, Cost::Unknown);
            assert_eq!(
                call.capacity, capacity,
                "OBSERVED the capacity of the settled call with {what} recorded; EXPECTED \
                 that attempt's class"
            );
        }
    }

    /// The same at a call's ordinary end, where the hold is settled and
    /// not dropped.
    #[tokio::test]
    async fn a_call_settled_at_its_end_carries_its_attempts_capacity() {
        let gate = Arc::new(RecordingGate::default());
        let context = context();
        let mut held = TeamHold::new(gate.clone(), hold(), context.clone(), call());
        held.dispatching();
        header_stage(&context, 1, 429, true);
        held.settle(true).await;
        let (_, _, call) = gate.settled.lock()[0].clone();
        assert_eq!(
            call.capacity,
            Some(CapacityClass::Overflow),
            "OBSERVED the capacity of a call settled after one attempt on the paid lane; \
             EXPECTED that lane's class"
        );
    }

    /// A trial's metered call that an API key served outside the paid lane
    /// is a fact with a settled amount at the list basis, and it says an
    /// API key served it: no lane. The paid lane's own call, and a call
    /// that is no trial's, are written as the paid lane's.
    #[test]
    fn a_trials_metered_fact_says_an_api_key_served_it() {
        let metered = Cost::Known {
            micros: 420,
            basis: Some(Basis::OverflowListPrice),
        };
        let shape = |call: SettledCall| {
            let fact = call.fact(&hold(), &metered, DEPLOYMENT, 5).expect("a fact");
            (
                fact.lane,
                fact.capacity_class,
                fact.basis,
                fact.settled_cost_micros,
                fact.list_cost_micros,
                fact.settlement_coverage,
            )
        };
        let text = |value: &str| Some(value.to_owned());
        assert_eq!(
            shape(SettledCall {
                trial: true,
                capacity: Some(CapacityClass::ApiKey),
                ..call()
            }),
            (
                None,
                text("api_key"),
                text("overflow_list_price"),
                Some(420),
                None,
                text("known")
            ),
            "OBSERVED (lane, capacity class, basis, settled micros, list micros, coverage) of \
             a trial's metered fact; EXPECTED an API key's, settled at the metered amount"
        );
        for paid_lane in [
            SettledCall {
                trial: true,
                capacity: Some(CapacityClass::Overflow),
                ..call()
            },
            SettledCall {
                capacity: Some(CapacityClass::ApiKey),
                ..call()
            },
        ] {
            assert_eq!(
                shape(paid_lane),
                (
                    text("paid"),
                    text("overflow"),
                    text("overflow_list_price"),
                    Some(420),
                    None,
                    text("known")
                ),
                "the paid lane's call and a call that is no trial's are written as before"
            );
        }
    }

    /// A campaign trial's fact with an unknown cost states a capacity (the
    /// team usage read needs one of a fact that states an amount): the
    /// recorded attempt's,
    /// each class by its own words, and an API key's with no lane when no
    /// attempt was recorded, since the trial's gate admits a call only
    /// where no other account can serve it. It states no basis: the amount
    /// is the worst case, not a price. A call that is no trial's is
    /// written as before.
    #[test]
    fn a_trials_unknown_cost_fact_states_the_capacity_that_billed_it() {
        let cases: [(Option<CapacityClass>, Option<&str>, &str); 4] = [
            (Some(CapacityClass::Overflow), Some("paid"), "overflow"),
            (Some(CapacityClass::ApiKey), None, "api_key"),
            (
                Some(CapacityClass::Subscription),
                Some("subscription"),
                "subscription",
            ),
            (None, None, "api_key"),
        ];
        for (capacity, lane, class) in cases {
            let trial = SettledCall {
                trial: true,
                capacity,
                ..call()
            };
            let fact = trial
                .fact(&hold(), &Cost::Unknown, DEPLOYMENT, 5)
                .expect("a fact");
            assert_eq!(
                (
                    fact.lane.as_deref(),
                    fact.capacity_class.as_deref(),
                    fact.basis.as_deref(),
                    fact.list_cost_micros,
                ),
                (lane, Some(class), None, Some(700)),
                "OBSERVED (lane, capacity class, basis, list micros) of a trial's unknown-cost \
                 fact with {capacity:?} recorded; EXPECTED that capacity, no basis and the \
                 worst case"
            );
        }
    }

    /// The writer's half of VIBE-3752: a call that is no trial's and whose
    /// cost is unknown states the capacity its attempt recorded, as a
    /// trial's does, so the usage read can show the unknown line under what
    /// served it. It states no amount: only a trial counts at its worst
    /// case. With no attempt recorded it states nothing, as before.
    #[test]
    fn a_persons_unknown_cost_fact_states_the_capacity_its_attempt_recorded() {
        let cases: [(Option<CapacityClass>, Option<&str>, Option<&str>); 5] = [
            (
                Some(CapacityClass::Overflow),
                Some("paid"),
                Some("overflow"),
            ),
            (Some(CapacityClass::ApiKey), None, Some("api_key")),
            (
                Some(CapacityClass::Subscription),
                Some("subscription"),
                Some("subscription"),
            ),
            (Some(CapacityClass::Reserved), None, Some("reserved")),
            (None, None, None),
        ];
        for (capacity, lane, class) in cases {
            let person = SettledCall { capacity, ..call() };
            let fact = person
                .fact(&hold(), &Cost::Unknown, DEPLOYMENT, 5)
                .expect("a fact");
            assert_eq!(
                (
                    fact.lane.as_deref(),
                    fact.capacity_class.as_deref(),
                    fact.basis.as_deref(),
                    fact.list_cost_micros,
                    fact.settled_cost_micros,
                    fact.team_id.is_some(),
                ),
                (lane, class, None, None, None, true),
                "OBSERVED (lane, capacity class, basis, list micros, settled micros, a team \
                 id) of an unknown-cost fact of a call that is no trial's, with {capacity:?} \
                 recorded; EXPECTED that capacity, no basis, no amount, and the team id the \
                 usage read takes as the fact's holder"
            );
        }
    }

    /// A pure admission refusal makes no provider call and records none.
    #[test]
    fn an_admission_refusal_makes_no_provider_call_and_records_no_attempt() {
        let call = call();
        assert!(call.attempts.is_empty());
        assert!(attempt_facts(&call, &Cost::Unknown).is_empty());
        assert!(call
            .facts(
                &hold(),
                &Cost::Known {
                    micros: 0,
                    basis: None
                },
                DEPLOYMENT,
                5
            )
            .is_empty());
    }
}
