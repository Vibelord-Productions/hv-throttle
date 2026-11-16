//! Per-commission inference budget admission at the native dispatch point.
//!
//! The authority reads settled facts from the mounted usage store and keeps
//! only open reservations in memory. A daemon restart therefore retains all
//! settled spend and drops only reservations that never produced a fact.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::header;
use axum::response::Response;
use futures_util::StreamExt as _;

use hv_contracts::ident::ShortText;
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::inference::{
    CapacityCause, CapacityScope, InferenceError, RunBudget, RunBudgetState, RunUnpriced,
};
use hv_inference::store::fact::RunLedger;

use super::{NativeRouteContext, PersonalUsageSink};

/// The refusal detail for a commission ceiling that would be exceeded.
pub const REFUSED_DETAIL: &str = "commission_budget_refused";
/// The refusal detail for an unpriced route under a strict policy.
pub const UNPRICED_DETAIL: &str = "commission_budget_unpriced";

/// Render a commission-budget refusal as the native 503 capacity document.
pub fn refusal_response(error: &InferenceError) -> Response {
    let body = serde_json::to_vec(error).unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = super::CAPACITY_STATUS;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    response
}

/// Whether an account that is billed per call can serve a budgeted call
/// (VIBE-3167). On a pool that holds an API-key account the provider bills
/// what Throttle does not settle, so a call with no price cannot be counted
/// and a call that ends with no amount keeps its reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolBilling {
    /// Only subscription accounts: nothing is billed per call.
    SubscriptionOnly,
    /// An API-key account in the pool can serve the call.
    ApiKeyCanServe,
}

/// What is known of a kept reservation's call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeptCall {
    /// Its usage fact was written and carries no amount.
    FactWithoutAmount,
    /// No usage fact was written for it (the caller hung up).
    NoFact,
}

/// The in-memory authority shared by all local socket connections.
#[derive(Clone)]
pub struct RunBudgetMount(pub Arc<RunBudgetGate>);

impl std::fmt::Debug for RunBudgetMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RunBudgetMount")
    }
}

/// Per-daemon reservations keyed by commission id.
pub struct RunBudgetGate {
    usage: Arc<dyn PersonalUsageSink>,
    held: Mutex<Held>,
}

/// Both kinds of reservation behind one lock, so a call moving from open to
/// kept is never seen in neither.
#[derive(Default)]
struct Held {
    /// Calls in flight.
    open: HashMap<String, u64>,
    /// Calls that ended with no amount where an API key can serve
    /// (VIBE-3167): counted against the ceiling while the daemon runs.
    kept: HashMap<String, Kept>,
}

#[derive(Clone, Copy, Default)]
struct Kept {
    micros: u64,
    /// The kept calls whose usage fact was written (with no amount).
    fact_calls: u64,
}

impl Held {
    fn reserved(&self, commission_id: &str) -> u64 {
        self.open
            .get(commission_id)
            .copied()
            .unwrap_or_default()
            .saturating_add(self.kept.get(commission_id).map_or(0, |kept| kept.micros))
    }

    fn close(&mut self, commission_id: &str, reserved: u64) {
        let current = self.open.get(commission_id).copied().unwrap_or_default();
        if current <= reserved {
            self.open.remove(commission_id);
        } else {
            self.open
                .insert(commission_id.to_owned(), current - reserved);
        }
    }
}

impl std::fmt::Debug for RunBudgetGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunBudgetGate").finish_non_exhaustive()
    }
}

impl RunBudgetGate {
    /// Mount the authority over the daemon's one usage writer.
    pub fn new(usage: Arc<dyn PersonalUsageSink>) -> Self {
        Self {
            usage,
            held: Mutex::new(Held::default()),
        }
    }

    /// [`Self::admit_for`] on a pool where nothing is billed per call.
    pub fn admit(
        self: &Arc<Self>,
        scope: &str,
        commission_id: &str,
        budget: &RunBudget,
        reserve_micros: u64,
    ) -> Result<RunHold, InferenceError> {
        self.admit_for(
            scope,
            commission_id,
            budget,
            reserve_micros,
            PoolBilling::SubscriptionOnly,
        )
    }

    /// Admit a request after the existing route and team checks. `reserve` is
    /// the catalogue's worst-case list price; zero means a model with no
    /// price.
    ///
    /// What counts against the ceiling (VIBE-3167): the settled amounts, the
    /// list-price estimates of calls with no settled amount, every
    /// reservation still held (calls in flight, and calls that ended with no
    /// amount where an API key can serve), and this call's reserve. The
    /// ceiling is approximate by design: an estimate is the list price of
    /// the call's own counts, not the provider's invoice, and a kept
    /// reservation is a worst case. It errs toward refusing early.
    ///
    /// A model with no price is refused before anything is sent when the
    /// commission says `refuse`, or when an API-key account can serve the
    /// call whatever the commission says: a billed call must never count as
    /// zero.
    pub fn admit_for(
        self: &Arc<Self>,
        scope: &str,
        commission_id: &str,
        budget: &RunBudget,
        reserve_micros: u64,
        pool: PoolBilling,
    ) -> Result<RunHold, InferenceError> {
        let ledger = self
            .usage
            .commission_ledger(scope, commission_id)
            .map_err(|detail| InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                scope: CapacityScope::Person,
                retry_after_ms: None,
                detail: short(&format!("{REFUSED_DETAIL}: {detail}")),
                // No figures: the ledger could not be read, and an unknown
                // figure is never written as zero.
                run_budget: None,
            })?;

        let mut held = self
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reserved = held.reserved(commission_id);
        let no_price_refused = reserve_micros == 0
            && (budget.unpriced == RunUnpriced::Refuse || pool == PoolBilling::ApiKeyCanServe);
        if no_price_refused {
            return Err(InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                scope: CapacityScope::Person,
                retry_after_ms: None,
                detail: short(UNPRICED_DETAIL),
                run_budget: Some(Self::state(budget, &ledger, &held, commission_id)),
            });
        }
        let total = ledger
            .settled_micros
            .saturating_add(ledger.estimated_micros)
            .saturating_add(reserved)
            .saturating_add(reserve_micros);
        if total > budget.ceiling_micro_usd.0 {
            return Err(InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                scope: CapacityScope::Person,
                retry_after_ms: None,
                detail: short(REFUSED_DETAIL),
                run_budget: Some(Self::state(budget, &ledger, &held, commission_id)),
            });
        }
        if reserve_micros > 0 {
            let open = held.open.entry(commission_id.to_owned()).or_default();
            *open = open.saturating_add(reserve_micros);
        }
        Ok(RunHold {
            gate: self.clone(),
            commission_id: commission_id.to_owned(),
            reserved: reserve_micros,
            dispatched: None,
        })
    }

    /// The reservations kept for calls that ended with no amount.
    pub fn kept_reserved(&self, commission_id: &str) -> u64 {
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .kept
            .get(commission_id)
            .map_or(0, |kept| kept.micros)
    }

    /// The kept calls of a commission whose usage fact was written.
    pub fn kept_fact_calls(&self, commission_id: &str) -> u64 {
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .kept
            .get(commission_id)
            .map_or(0, |kept| kept.fact_calls)
    }

    fn keep(&self, commission_id: &str, reserved: u64, call: KeptCall) {
        if reserved == 0 {
            return;
        }
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        held.close(commission_id, reserved);
        let kept = held.kept.entry(commission_id.to_owned()).or_default();
        kept.micros = kept.micros.saturating_add(reserved);
        if call == KeptCall::FactWithoutAmount {
            kept.fact_calls = kept.fact_calls.saturating_add(1);
        }
    }

    fn state(
        budget: &RunBudget,
        ledger: &RunLedger,
        held: &Held,
        commission_id: &str,
    ) -> RunBudgetState {
        let kept_fact_calls = held
            .kept
            .get(commission_id)
            .map_or(0, |kept| kept.fact_calls);
        RunBudgetState {
            ceiling_micro_usd: budget.ceiling_micro_usd,
            settled_micro_usd: MicroDollars(ledger.settled_micros),
            estimated_micro_usd: MicroDollars(ledger.estimated_micros),
            reserved_micro_usd: MicroDollars(held.reserved(commission_id)),
            unpriced_calls: ledger.unpriced_calls.saturating_add(ledger.unchecked_calls),
            priced_calls: ledger.counted_calls,
            // The API-key facts with no amount, less the ones whose
            // reservation this daemon still keeps.
            unpriced_unheld_calls: ledger
                .api_key_unpriced_calls
                .saturating_sub(kept_fact_calls),
        }
    }

    fn release(&self, commission_id: &str, reserved: u64) {
        if reserved == 0 {
            return;
        }
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .close(commission_id, reserved);
    }

    /// The currently open reservation for tests and receipt diagnostics.
    pub fn open_reserved(&self, commission_id: &str) -> u64 {
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .open
            .get(commission_id)
            .copied()
            .unwrap_or_default()
    }
}

/// One open reservation. Dropped before the call was sent, or on a pool where
/// nothing is billed per call, it releases the reservation. Dropped after the
/// call was sent where an API key can serve (the caller hung up and no
/// outcome is known), it keeps it.
pub struct RunHold {
    gate: Arc<RunBudgetGate>,
    commission_id: String,
    reserved: u64,
    dispatched: Option<PoolBilling>,
}

impl std::fmt::Debug for RunHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunHold")
            .field("commission_id", &self.commission_id)
            .field("reserved", &self.reserved)
            .finish()
    }
}

impl RunHold {
    /// Release this hold exactly once.
    pub fn release(mut self) {
        let reserved = std::mem::take(&mut self.reserved);
        self.gate.release(&self.commission_id, reserved);
    }

    /// The reservation amount.
    pub fn reserved_micros(&self) -> u64 {
        self.reserved
    }

    /// The call is being sent to a provider on a pool with this billing.
    pub fn dispatching(&mut self, pool: PoolBilling) {
        self.dispatched = Some(pool);
    }

    /// The call ended with no amount on an API key: its reservation stays
    /// counted against the ceiling while the daemon runs.
    pub fn keep(mut self, call: KeptCall) {
        let reserved = std::mem::take(&mut self.reserved);
        self.gate.keep(&self.commission_id, reserved, call);
    }
}

impl Drop for RunHold {
    fn drop(&mut self) {
        if self.reserved == 0 {
            return;
        }
        let reserved = std::mem::take(&mut self.reserved);
        match self.dispatched {
            Some(PoolBilling::ApiKeyCanServe) => {
                self.gate
                    .keep(&self.commission_id, reserved, KeptCall::NoFact);
            }
            Some(PoolBilling::SubscriptionOnly) | None => {
                self.gate.release(&self.commission_id, reserved);
            }
        }
    }
}

/// Settle `hold` after the response body ends, by how the call ended
/// (VIBE-3167). Its usage fact carries an amount: the reservation is
/// released and the ledger counts the amount. An API key served the call and
/// its fact carries no amount (an interrupted call, a cache write, a speed
/// asked), or no fact was written: the reservation is kept. Any other
/// capacity: released, as before. Dropping the wrapper early (the caller
/// hung up) goes through `RunHold`'s drop path.
pub fn settle_when_body_ends(
    response: Response,
    hold: RunHold,
    context: Arc<NativeRouteContext>,
) -> Response {
    let (parts, body) = response.into_parts();
    let mut data = body.into_data_stream();
    let stream = async_stream::stream! {
        while let Some(chunk) = data.next().await {
            yield chunk;
        }
        match (context.fact_amount(), context.served_on_api_key()) {
            (Some(true), _) | (_, false) => hold.release(),
            (Some(false), true) => hold.keep(KeptCall::FactWithoutAmount),
            (None, true) => hold.keep(KeptCall::NoFact),
        }
    };
    Response::from_parts(parts, Body::from_stream(stream))
}

impl PoolBilling {
    /// The billing of the pool that serves the call of `context`.
    pub fn of(context: &NativeRouteContext) -> Self {
        if context.api_key_can_serve() {
            Self::ApiKeyCanServe
        } else {
            Self::SubscriptionOnly
        }
    }
}

fn short(detail: &str) -> ShortText {
    ShortText::new(detail)
        .unwrap_or_else(|_| ShortText::new(REFUSED_DETAIL).expect("static detail"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Ledger {
        row: RunLedger,
    }

    impl PersonalUsageSink for Ledger {
        fn record(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _outcome: &hv_contracts::ports::inference::InferenceOutcome,
        ) -> bool {
            false
        }

        fn record_interrupted(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<hv_contracts::ports::inference::CapacityClass>,
        ) -> bool {
            false
        }

        fn commission_ledger(&self, _scope: &str, _commission: &str) -> Result<RunLedger, String> {
            Ok(self.row)
        }
    }

    /// A usage sink whose ledger cannot be read (the trait's default).
    #[derive(Debug)]
    struct NoLedger;

    impl PersonalUsageSink for NoLedger {
        fn record(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _outcome: &hv_contracts::ports::inference::InferenceOutcome,
        ) -> bool {
            false
        }

        fn record_interrupted(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<hv_contracts::ports::inference::CapacityClass>,
        ) -> bool {
            false
        }
    }

    /// When the ledger cannot be read, the call is refused and the refusal
    /// carries no figures: nothing is known, and an unknown figure is never
    /// written as zero (VIBE-3167).
    #[test]
    fn a_ledger_that_cannot_be_read_refuses_with_no_figures() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(NoLedger)));
        let refusal = gate
            .admit("local", "commission", &budget(100), 10)
            .expect_err("no ledger, no admission");
        let InferenceError::Capacity {
            cause,
            detail,
            run_budget,
            ..
        } = refusal
        else {
            panic!("OBSERVED another error; EXPECTED a capacity refusal");
        };
        assert_eq!(cause, CapacityCause::CommissionBudget);
        assert!(detail.as_str().starts_with(REFUSED_DETAIL));
        assert_eq!(
            run_budget, None,
            "OBSERVED figures on a refusal whose ledger could not be read; EXPECTED none: \
             zeros would say nothing was spent"
        );
    }

    fn budget(ceiling: u64) -> RunBudget {
        RunBudget {
            ceiling_micro_usd: MicroDollars(ceiling),
            unpriced: RunUnpriced::Allow,
        }
    }

    #[test]
    fn boundary_equal_is_admitted_and_open_holds_count() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger::default(),
        })));
        let hold = gate
            .admit("local", "commission", &budget(100), 100)
            .unwrap();
        assert_eq!(gate.open_reserved("commission"), 100);
        drop(hold);
        assert_eq!(gate.open_reserved("commission"), 0);
    }

    #[test]
    fn unpriced_allow_admits_without_a_hold() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger::default(),
        })));
        let hold = gate
            .admit("local", "commission", &budget(100), 0)
            .expect("allow policy admits an unpriced call");
        assert_eq!(hold.reserved_micros(), 0);
        assert_eq!(gate.open_reserved("commission"), 0);
    }

    #[test]
    fn one_micros_over_refuses_before_dispatch() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger::default(),
        })));
        let _hold = gate
            .admit("local", "commission", &budget(100), 100)
            .unwrap();
        let refusal = gate
            .admit("local", "commission", &budget(100), 1)
            .unwrap_err();
        assert!(matches!(
            refusal,
            InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                ..
            }
        ));
    }

    #[test]
    fn settled_facts_leave_only_the_remaining_ceiling() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger {
                settled_micros: 90,
                ..RunLedger::default()
            },
        })));
        let refusal = gate
            .admit("local", "commission", &budget(100), 11)
            .unwrap_err();
        assert!(matches!(
            refusal,
            InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                ..
            }
        ));
    }

    #[test]
    fn restart_counts_settled_facts_only() {
        let ledger = Arc::new(Ledger {
            row: RunLedger {
                settled_micros: 40,
                ..RunLedger::default()
            },
        });
        let first = Arc::new(RunBudgetGate::new(ledger.clone()));
        let _first_hold = first
            .admit("local", "commission", &budget(100), 60)
            .expect("first daemon admits the remaining ceiling");
        let restarted = Arc::new(RunBudgetGate::new(ledger));
        let second_hold = restarted
            .admit("local", "commission", &budget(100), 60)
            .expect("restart counts durable facts without the old process hold");
        assert_eq!(restarted.open_reserved("commission"), 60);
        drop(second_hold);
    }

    #[test]
    fn refusal_state_counts_unpriced_and_unchecked_facts() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger {
                settled_micros: 90,
                unpriced_calls: 2,
                unchecked_calls: 3,
                ..RunLedger::default()
            },
        })));
        let refusal = gate
            .admit("local", "commission", &budget(100), 11)
            .expect_err("the settled plus reserved amount exceeds the ceiling");
        let InferenceError::Capacity { run_budget, .. } = refusal else {
            panic!("expected a commission budget refusal");
        };
        let state = run_budget.expect("figures on a commission budget refusal");
        assert_eq!(state.settled_micro_usd, MicroDollars(90));
        assert_eq!(state.reserved_micro_usd, MicroDollars(0));
        assert_eq!(state.unpriced_calls, 5);
    }

    fn refused_detail(error: &InferenceError) -> String {
        match error {
            InferenceError::Capacity { detail, .. } => detail.as_str().to_owned(),
            other => panic!("OBSERVED {other:?}; EXPECTED a capacity refusal"),
        }
    }

    /// VIBE-3167: a call with no settled amount and a list-price estimate
    /// counts against the ceiling at its estimate.
    #[test]
    fn list_price_estimates_count_against_the_ceiling() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger {
                settled_micros: 40,
                estimated_micros: 50,
                counted_calls: 2,
                ..RunLedger::default()
            },
        })));
        let at_the_ceiling = gate.admit("local", "commission", &budget(100), 10);
        assert!(
            at_the_ceiling.is_ok(),
            "OBSERVED a refusal at 40 settled, 50 estimated and 10 to reserve under a ceiling \
             of 100; EXPECTED the boundary admitted"
        );
        drop(at_the_ceiling);
        let over = gate.admit("local", "commission", &budget(100), 11);
        assert!(
            over.is_err(),
            "OBSERVED a call admitted with 40 settled, 50 estimated and 11 to reserve under a \
             ceiling of 100; EXPECTED the estimates counted and the call refused"
        );
        assert_eq!(refused_detail(&over.unwrap_err()), REFUSED_DETAIL);
    }

    /// VIBE-3167, the coordinator's red: a run of API-key calls that each
    /// end with no amount (interrupted, a cache write, a speed asked) must
    /// not pass its ceiling. Each call's reservation stays counted.
    #[test]
    fn a_run_of_calls_that_end_with_no_amount_does_not_pass_its_ceiling() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger::default(),
        })));
        let mut first = gate
            .admit_for(
                "local",
                "commission",
                &budget(100),
                60,
                PoolBilling::ApiKeyCanServe,
            )
            .expect("the first call fits");
        first.dispatching(PoolBilling::ApiKeyCanServe);
        first.keep(KeptCall::FactWithoutAmount);
        assert_eq!(
            (
                gate.open_reserved("commission"),
                gate.kept_reserved("commission")
            ),
            (0, 60),
            "OBSERVED (open, kept) after an API-key call ended with no amount; EXPECTED its 60 \
             kept and nothing open"
        );
        let second = gate.admit_for(
            "local",
            "commission",
            &budget(100),
            60,
            PoolBilling::ApiKeyCanServe,
        );
        let Err(refusal) = second else {
            panic!(
                "OBSERVED a second 60 admitted under a ceiling of 100 after the first call ended \
                 with no amount; EXPECTED it refused: the first call's reservation is kept"
            );
        };
        assert_eq!(refused_detail(&refusal), REFUSED_DETAIL);
        let InferenceError::Capacity { run_budget, .. } = refusal else {
            unreachable!()
        };
        assert_eq!(
            run_budget.expect("the figures").reserved_micro_usd,
            MicroDollars(60),
            "OBSERVED the reserved figure at the refusal; EXPECTED the kept 60"
        );
    }

    /// A caller that hangs up after the call was sent leaves no outcome. On
    /// a pool where an API key can serve, the reservation is kept; on a
    /// subscription-only pool, and before anything was sent, it is released.
    #[test]
    fn a_dispatched_call_that_is_dropped_keeps_its_reservation_where_an_api_key_can_serve() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger::default(),
        })));
        let not_sent = gate
            .admit_for(
                "local",
                "commission",
                &budget(100),
                30,
                PoolBilling::ApiKeyCanServe,
            )
            .unwrap();
        drop(not_sent);
        assert_eq!(
            (
                gate.open_reserved("commission"),
                gate.kept_reserved("commission")
            ),
            (0, 0),
            "OBSERVED (open, kept) after a hold dropped before dispatch; EXPECTED both zero"
        );
        let mut subscription = gate
            .admit_for(
                "local",
                "commission",
                &budget(100),
                30,
                PoolBilling::SubscriptionOnly,
            )
            .unwrap();
        subscription.dispatching(PoolBilling::SubscriptionOnly);
        drop(subscription);
        assert_eq!(
            (
                gate.open_reserved("commission"),
                gate.kept_reserved("commission")
            ),
            (0, 0),
            "OBSERVED (open, kept) after a dropped call on a subscription-only pool; EXPECTED \
             both zero"
        );
        let mut billed = gate
            .admit_for(
                "local",
                "commission",
                &budget(100),
                30,
                PoolBilling::ApiKeyCanServe,
            )
            .unwrap();
        billed.dispatching(PoolBilling::ApiKeyCanServe);
        drop(billed);
        assert_eq!(
            (
                gate.open_reserved("commission"),
                gate.kept_reserved("commission")
            ),
            (0, 30),
            "OBSERVED (open, kept) after a dispatched call was dropped where an API key can \
             serve; EXPECTED its 30 kept"
        );
    }

    /// A call whose fact carries an amount, or that was answered without a
    /// stream, frees its reservation: the ledger counts the amount instead.
    #[test]
    fn a_released_call_frees_its_reservation() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger::default(),
        })));
        let mut hold = gate
            .admit_for(
                "local",
                "commission",
                &budget(100),
                30,
                PoolBilling::ApiKeyCanServe,
            )
            .unwrap();
        hold.dispatching(PoolBilling::ApiKeyCanServe);
        hold.release();
        assert_eq!(
            (
                gate.open_reserved("commission"),
                gate.kept_reserved("commission")
            ),
            (0, 0)
        );
    }

    /// VIBE-3167: a model with no price is refused before anything is sent
    /// where an API-key account can serve the call, whatever the
    /// commission's `unpriced` word says. On a subscription-only pool the
    /// word decides, as before.
    #[test]
    fn a_model_with_no_price_is_refused_where_an_api_key_can_serve() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger::default(),
        })));
        let allow = budget(100);
        assert_eq!(allow.unpriced, RunUnpriced::Allow);
        assert!(
            gate.admit_for(
                "local",
                "commission",
                &allow,
                0,
                PoolBilling::SubscriptionOnly
            )
            .is_ok(),
            "OBSERVED a refusal for a model with no price on a subscription-only pool under \
             `allow`; EXPECTED the word to decide"
        );
        let billed = gate.admit_for(
            "local",
            "commission",
            &allow,
            0,
            PoolBilling::ApiKeyCanServe,
        );
        let Err(refusal) = billed else {
            panic!(
                "OBSERVED a model with no price admitted under `allow` where an API key can \
                 serve; EXPECTED it refused before anything is sent"
            );
        };
        assert_eq!(refused_detail(&refusal), UNPRICED_DETAIL);
        assert_eq!(gate.open_reserved("commission"), 0);
    }

    /// The figures of a refusal (VIBE-3167): the estimate beside the settled
    /// amount, the calls the two sums count, the kept reservation in the
    /// reserved figure, and the API-key calls with no amount whose
    /// reservation is not held now. A daemon that kept one of two such calls
    /// says one is not held; a daemon started afterwards holds none and says
    /// two.
    #[test]
    fn the_state_counts_calls_and_says_which_reservations_are_not_held() {
        let ledger = Arc::new(Ledger {
            row: RunLedger {
                settled_micros: 40,
                estimated_micros: 3,
                unpriced_calls: 2,
                unchecked_calls: 1,
                counted_calls: 4,
                api_key_unpriced_calls: 2,
                facts: 7,
            },
        });
        let figures = |gate: &Arc<RunBudgetGate>| -> RunBudgetState {
            let refusal = gate
                .admit_for(
                    "local",
                    "commission",
                    &budget(100),
                    60,
                    PoolBilling::ApiKeyCanServe,
                )
                .expect_err("60 more does not fit");
            let InferenceError::Capacity { run_budget, .. } = refusal else {
                panic!("OBSERVED another error; EXPECTED a capacity refusal");
            };
            run_budget.expect("the figures")
        };
        let gate = Arc::new(RunBudgetGate::new(ledger.clone()));
        let mut kept = gate
            .admit_for(
                "local",
                "commission",
                &budget(100),
                50,
                PoolBilling::ApiKeyCanServe,
            )
            .expect("50 fits beside 43");
        kept.dispatching(PoolBilling::ApiKeyCanServe);
        kept.keep(KeptCall::FactWithoutAmount);
        assert_eq!(
            figures(&gate),
            RunBudgetState {
                ceiling_micro_usd: MicroDollars(100),
                settled_micro_usd: MicroDollars(40),
                estimated_micro_usd: MicroDollars(3),
                reserved_micro_usd: MicroDollars(50),
                unpriced_calls: 3,
                priced_calls: 4,
                unpriced_unheld_calls: 1,
            },
            "OBSERVED the figures of a daemon that keeps one of two API-key calls with no \
             amount; EXPECTED the estimate apart from the settled amount, 50 reserved, one call \
             not held"
        );
        let restarted = Arc::new(RunBudgetGate::new(ledger));
        let after = figures(&restarted);
        assert_eq!(
            (after.reserved_micro_usd, after.unpriced_unheld_calls),
            (MicroDollars(0), 2),
            "OBSERVED (reserved, not held) after a restart; EXPECTED nothing reserved and both \
             API-key calls with no amount said to be not held"
        );
    }

    #[test]
    fn strict_unpriced_policy_refuses_before_a_hold() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger::default(),
        })));
        let mut strict = budget(100);
        strict.unpriced = RunUnpriced::Refuse;
        let refusal = gate.admit("local", "commission", &strict, 0).unwrap_err();
        assert!(matches!(
            refusal,
            InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                ..
            }
        ));
        assert_eq!(gate.open_reserved("commission"), 0);
    }
}
