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

use super::PersonalUsageSink;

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

/// The in-memory authority shared by all local socket connections.
#[derive(Clone)]
pub struct RunBudgetMount(pub Arc<RunBudgetGate>);

impl std::fmt::Debug for RunBudgetMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RunBudgetMount")
    }
}

/// Per-daemon open reservations keyed by commission id.
pub struct RunBudgetGate {
    usage: Arc<dyn PersonalUsageSink>,
    open: Mutex<HashMap<String, u64>>,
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
            open: Mutex::new(HashMap::new()),
        }
    }

    /// Admit a request after the existing route and team checks. `reserve` is
    /// the catalogue's worst-case list price; zero means an unchecked route.
    pub fn admit(
        self: &Arc<Self>,
        scope: &str,
        commission_id: &str,
        budget: &RunBudget,
        reserve_micros: u64,
    ) -> Result<RunHold, InferenceError> {
        let ledger = self
            .usage
            .commission_ledger(scope, commission_id)
            .map_err(|detail| InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                scope: CapacityScope::Person,
                retry_after_ms: None,
                detail: short(&format!("{REFUSED_DETAIL}: {detail}")),
                run_budget: Some(RunBudgetState {
                    ceiling_micro_usd: budget.ceiling_micro_usd,
                    settled_micro_usd: MicroDollars(0),
                    reserved_micro_usd: MicroDollars(0),
                    unpriced_calls: 0,
                }),
            })?;

        if reserve_micros == 0 && budget.unpriced == RunUnpriced::Refuse {
            return Err(InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                scope: CapacityScope::Person,
                retry_after_ms: None,
                detail: short(UNPRICED_DETAIL),
                run_budget: Some(self.state(budget, &ledger, 0)),
            });
        }

        let mut open = self
            .open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reserved = open.get(commission_id).copied().unwrap_or_default();
        let total = ledger
            .settled_micros
            .saturating_add(reserved)
            .saturating_add(reserve_micros);
        if total > budget.ceiling_micro_usd.0 {
            return Err(InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                scope: CapacityScope::Person,
                retry_after_ms: None,
                detail: short(REFUSED_DETAIL),
                run_budget: Some(self.state(budget, &ledger, reserved)),
            });
        }
        if reserve_micros > 0 {
            open.insert(
                commission_id.to_owned(),
                reserved.saturating_add(reserve_micros),
            );
        }
        Ok(RunHold {
            gate: self.clone(),
            commission_id: commission_id.to_owned(),
            reserved: reserve_micros,
        })
    }

    fn state(&self, budget: &RunBudget, ledger: &RunLedger, reserved: u64) -> RunBudgetState {
        RunBudgetState {
            ceiling_micro_usd: budget.ceiling_micro_usd,
            settled_micro_usd: MicroDollars(ledger.settled_micros),
            reserved_micro_usd: MicroDollars(reserved),
            unpriced_calls: ledger.unpriced_calls.saturating_add(ledger.unchecked_calls),
        }
    }

    fn release(&self, commission_id: &str, reserved: u64) {
        if reserved == 0 {
            return;
        }
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = open.get(commission_id).copied().unwrap_or_default();
        if current <= reserved {
            open.remove(commission_id);
        } else {
            open.insert(commission_id.to_owned(), current - reserved);
        }
    }

    /// The currently open reservation for tests and receipt diagnostics.
    pub fn open_reserved(&self, commission_id: &str) -> u64 {
        self.open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(commission_id)
            .copied()
            .unwrap_or_default()
    }
}

/// One open reservation. Dropping it releases the reservation.
pub struct RunHold {
    gate: Arc<RunBudgetGate>,
    commission_id: String,
    reserved: u64,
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
}

impl Drop for RunHold {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.gate.release(&self.commission_id, self.reserved);
            self.reserved = 0;
        }
    }
}

/// Release `hold` after the response body ends. Dropping the wrapper early
/// releases it through `RunHold`'s drop path.
pub fn settle_when_body_ends(response: Response, hold: RunHold) -> Response {
    let (parts, body) = response.into_parts();
    let mut data = body.into_data_stream();
    let stream = async_stream::stream! {
        while let Some(chunk) = data.next().await {
            yield chunk;
        }
        hold.release();
    };
    Response::from_parts(parts, Body::from_stream(stream))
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
        ) {
        }

        fn record_interrupted(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<hv_contracts::ports::inference::CapacityClass>,
        ) {
        }

        fn commission_ledger(&self, _scope: &str, _commission: &str) -> Result<RunLedger, String> {
            Ok(self.row)
        }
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
