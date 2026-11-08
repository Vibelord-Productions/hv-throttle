//! Experiment budgets (PRD §7): hard request controls versus measured
//! thresholds, the per-attempt reservation, the one-in-flight overshoot and
//! the residual exposure an unresolved attempt keeps.
//!
//! * A **hard control** is checked BEFORE dispatch: request count, the
//!   input-size ceiling, a provider output-limit parameter the adapter
//!   supports and a hard total-token bound the adapter can keep. Each
//!   [`Reservation`] includes the next attempt's conservative OBSERVABLE
//!   exposure (input ceiling + supported output limit); an adapter with no
//!   supported output limit reserves `unbounded_output`, which refuses
//!   dispatch, and an exposure above the plan's hard total-token bound
//!   ([`BudgetLedger::with_total_token_bound`]) is refused
//!   `total_token_bound` (E5 review round 3).
//! * A **measured threshold** (observed tokens, observed output, quota
//!   movement) is evaluated AFTER evidence arrives and may overshoot by the
//!   one in-flight attempt; [`BudgetLedger::overshoot`] says so and never
//!   claims a hard bound on hidden provider charge — the quota coefficient
//!   is unknown until calibrated. The ledger evaluates the observed tokens
//!   and output ([`BudgetLedger::measured_stop`]); the quota movement is the
//!   evidence feed's, and the runner holds the plan's threshold against
//!   it.
//!
//! * An attempt whose evidence lands WITHOUT every native usage class is
//!   accounting-unresolved: it keeps its reservation (and so its residual
//!   exposure and the single flight) until real evidence reports every
//!   class. An unknown class is never counted as an observed zero.
//! * An attempt the dispatcher never sent releases its reservation with no
//!   usage counted; its request stays spent.
//! * An attempt the provider refused (authentication or rate) and that
//!   reported NO usage at all served nothing: it releases its reservation
//!   with no usage counted, its request stays spent, and the ledger lists it
//!   under [`BudgetLedger::provider_refused`] — never as an observed zero
//!   and never as an unknown held forever (E5 review round 2).
//!
//! Warmup requests count against every budget. Pure bookkeeping: no money
//! authority, no settlement (that stays the proxy's).

use std::collections::{BTreeMap, BTreeSet};

use super::admission::AttemptId;

/// A token class, in E4's `TokenClass::ALL` order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TokenClass {
    /// Uncached input.
    FreshInput,
    /// Cache-write input.
    CacheWrite,
    /// Cache-read input.
    CacheRead,
    /// Output (reasoning included where the provider reports it).
    Output,
}

impl TokenClass {
    /// Every class.
    pub const ALL: [Self; 4] = [
        Self::FreshInput,
        Self::CacheWrite,
        Self::CacheRead,
        Self::Output,
    ];

    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FreshInput => "fresh_input",
            Self::CacheWrite => "cache_write",
            Self::CacheRead => "cache_read",
            Self::Output => "output",
        }
    }
}

/// Token counts by class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClassTokens {
    /// Uncached input.
    pub fresh_input: u64,
    /// Cache-write input.
    pub cache_write: u64,
    /// Cache-read input.
    pub cache_read: u64,
    /// Output.
    pub output: u64,
}

impl ClassTokens {
    /// One class.
    pub fn get(&self, class: TokenClass) -> u64 {
        match class {
            TokenClass::FreshInput => self.fresh_input,
            TokenClass::CacheWrite => self.cache_write,
            TokenClass::CacheRead => self.cache_read,
            TokenClass::Output => self.output,
        }
    }

    /// Every class summed.
    pub fn total(&self) -> u64 {
        TokenClass::ALL
            .iter()
            .fold(0_u64, |sum, class| sum.saturating_add(self.get(*class)))
    }

    /// Class-wise saturating sum.
    pub fn plus(&self, other: &ClassTokens) -> ClassTokens {
        ClassTokens {
            fresh_input: self.fresh_input.saturating_add(other.fresh_input),
            cache_write: self.cache_write.saturating_add(other.cache_write),
            cache_read: self.cache_read.saturating_add(other.cache_read),
            output: self.output.saturating_add(other.output),
        }
    }
}

/// An experiment's budgets, pinned in the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Budgets {
    /// Upstream attempts, warmup included (a HARD control).
    pub requests: u32,
    /// Elapsed wall time from admission, milliseconds (a HARD control on
    /// dispatch; the provider may still run past it).
    pub elapsed_ms: u64,
    /// Observed tokens per class (MEASURED thresholds).
    pub tokens: ClassTokens,
    /// Observed output tokens across attempts (a MEASURED threshold).
    pub output_tokens: u64,
}

/// Whether a bound is enforced before dispatch or measured after evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BoundLabel {
    /// Checked before dispatch; dispatch is refused when it would not hold.
    Hard,
    /// Evaluated after evidence; may overshoot by the one in-flight
    /// attempt.
    Measured,
}

impl BoundLabel {
    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hard => "hard",
            Self::Measured => "measured",
        }
    }
}

/// An attempt's conservative OBSERVABLE exposure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Exposure {
    /// Input ceiling plus the supported output-limit parameter.
    Bounded {
        /// The input-size ceiling, tokens.
        input_tokens: u64,
        /// The output-limit parameter sent with the request, tokens.
        output_tokens: u64,
    },
    /// The adapter supports no output-limit parameter: nothing bounds the
    /// output, so no reservation can be made and dispatch is refused.
    UnboundedOutput,
}

impl Exposure {
    /// The observable total, `None` when unbounded.
    pub fn total(&self) -> Option<u64> {
        match self {
            Self::Bounded {
                input_tokens,
                output_tokens,
            } => Some(input_tokens.saturating_add(*output_tokens)),
            Self::UnboundedOutput => None,
        }
    }
}

/// A bounded exposure sum (several unresolved attempts).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ExposureSum {
    /// Attempts summed.
    pub attempts: u32,
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
}

impl ExposureSum {
    fn include(&mut self, exposure: &Exposure) {
        if let Exposure::Bounded {
            input_tokens,
            output_tokens,
        } = exposure
        {
            self.attempts = self.attempts.saturating_add(1);
            self.input_tokens = self.input_tokens.saturating_add(*input_tokens);
            self.output_tokens = self.output_tokens.saturating_add(*output_tokens);
        }
    }
}

/// One attempt's reservation: one request plus its conservative observable
/// exposure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Reservation {
    /// The attempt the reservation covers.
    pub attempt: AttemptId,
    /// The next attempt's conservative observable exposure.
    pub exposure: Exposure,
    /// Whether the attempt is a cache warmup (counted like any other).
    pub warmup: bool,
}

/// Why a reservation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BudgetRefusal {
    /// The adapter supports no output-limit parameter.
    UnboundedOutput,
    /// The request budget is spent.
    RequestBudget,
    /// The next attempt's observable exposure would pass a token budget.
    TokenBudget,
    /// The next attempt's output limit would pass the output budget.
    OutputBudget,
    /// The next attempt's observable exposure would pass the plan's hard
    /// total-token bound (a HARD control).
    TotalTokenBound,
    /// An attempt is still in flight or unresolved (single-flight).
    PriorAttemptUnresolved,
}

impl BudgetRefusal {
    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnboundedOutput => "unbounded_output",
            Self::RequestBudget => "request_budget",
            Self::TokenBudget => "token_budget",
            Self::OutputBudget => "output_budget",
            Self::TotalTokenBound => "total_token_bound",
            Self::PriorAttemptUnresolved => "prior_attempt_unresolved",
        }
    }
}

/// What the evidence said an attempt consumed. Classes the provider did
/// not report are `None` — never zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ObservedUsage {
    /// Uncached input.
    pub fresh_input: Option<u64>,
    /// Cache-write input.
    pub cache_write: Option<u64>,
    /// Cache-read input.
    pub cache_read: Option<u64>,
    /// Output.
    pub output: Option<u64>,
}

impl ObservedUsage {
    /// The evidence of a provider that reported NO usage at all: every
    /// class unknown — never zero.
    pub const UNREPORTED: Self = Self {
        fresh_input: None,
        cache_write: None,
        cache_read: None,
        output: None,
    };

    /// The reported classes; `None` when ANY class is unknown, so an
    /// unknown is never folded as zero.
    pub fn known(&self) -> Option<ClassTokens> {
        Some(ClassTokens {
            fresh_input: self.fresh_input?,
            cache_write: self.cache_write?,
            cache_read: self.cache_read?,
            output: self.output?,
        })
    }
}

/// The unknown quota coefficient's consequence for a hidden charge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HiddenCharge {
    /// The coefficient is not calibrated: no preflight ceiling on hidden
    /// provider charge exists, and none is claimed.
    UnknownCoefficient,
}

/// The overshoot a measured stop may still incur (PRD §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Overshoot {
    /// Attempts that may still land after a measured stop: at most one.
    pub in_flight_attempts: u32,
    /// Their conservative observable exposure (`None` when none in
    /// flight).
    pub observable_exposure: Option<Exposure>,
    /// Always `measured`: a quota-threshold stop is never a hard bound.
    pub label: BoundLabel,
    /// Hidden charge: never bounded while the coefficient is unknown.
    pub hidden_charge: HiddenCharge,
}

/// The budget ledger of one experiment on one physical entitlement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetLedger {
    budgets: Budgets,
    total_token_bound: Option<u64>,
    requests: u32,
    warmup_requests: u32,
    observed: ClassTokens,
    unknown_usage: BTreeSet<AttemptId>,
    provider_refused: BTreeSet<AttemptId>,
    in_flight: Option<Reservation>,
    unresolved: BTreeMap<AttemptId, Reservation>,
}

impl BudgetLedger {
    /// A fresh ledger.
    pub fn new(budgets: Budgets) -> Self {
        Self {
            budgets,
            total_token_bound: None,
            requests: 0,
            warmup_requests: 0,
            observed: ClassTokens::default(),
            unknown_usage: BTreeSet::new(),
            provider_refused: BTreeSet::new(),
            in_flight: None,
            unresolved: BTreeMap::new(),
        }
    }

    /// The ledger with the plan's hard total-token bound: every
    /// reservation whose observable exposure would pass it is refused
    /// `total_token_bound` (a HARD control, checked before dispatch).
    #[must_use]
    pub fn with_total_token_bound(mut self, bound: Option<u64>) -> Self {
        self.total_token_bound = bound;
        self
    }

    /// The pinned budgets.
    pub fn budgets(&self) -> &Budgets {
        &self.budgets
    }

    /// The hard total-token bound every reservation is held to.
    pub fn total_token_bound(&self) -> Option<u64> {
        self.total_token_bound
    }

    /// Attempts reserved so far (warmup included).
    pub fn requests_spent(&self) -> u32 {
        self.requests
    }

    /// Warmup attempts reserved so far.
    pub fn warmup_requests(&self) -> u32 {
        self.warmup_requests
    }

    /// Requests left.
    pub fn requests_remaining(&self) -> u32 {
        self.budgets.requests.saturating_sub(self.requests)
    }

    /// Observed tokens of the attempts whose evidence reported EVERY class.
    /// An attempt with an unreported class adds nothing here: it stays
    /// unresolved with its reserved exposure ([`Self::residual_exposure`]),
    /// so an unknown is never read as an observed zero.
    pub fn observed(&self) -> &ClassTokens {
        &self.observed
    }

    /// Attempts whose evidence landed with an unknown usage class and that
    /// are still unresolved (never folded as zero).
    pub fn unknown_usage(&self) -> Vec<AttemptId> {
        self.unknown_usage.iter().copied().collect()
    }

    /// How many attempts [`Self::unknown_usage`] holds.
    pub fn unknown_usage_attempts(&self) -> u32 {
        u32::try_from(self.unknown_usage.len()).unwrap_or(u32::MAX)
    }

    /// Attempts the provider refused with no usage reported, released by
    /// [`Self::release_refused`]: nothing was served, nothing is counted.
    pub fn provider_refused(&self) -> Vec<AttemptId> {
        self.provider_refused.iter().copied().collect()
    }

    /// The attempt in flight.
    pub fn in_flight(&self) -> Option<&Reservation> {
        self.in_flight.as_ref()
    }

    /// Reserve the next attempt: refused while one is in flight or
    /// unresolved, when the request budget is spent, when the adapter
    /// supports no output limit, when the observable exposure would pass
    /// the hard total-token bound, or when it would pass a token or output
    /// budget. An accepted reservation counts the request at once — warmup
    /// included.
    pub fn reserve(
        &mut self,
        attempt: AttemptId,
        exposure: Exposure,
        warmup: bool,
    ) -> Result<Reservation, BudgetRefusal> {
        if self.in_flight.is_some() || !self.unresolved.is_empty() {
            return Err(BudgetRefusal::PriorAttemptUnresolved);
        }
        if self.requests >= self.budgets.requests {
            return Err(BudgetRefusal::RequestBudget);
        }
        let Exposure::Bounded {
            input_tokens,
            output_tokens,
        } = exposure
        else {
            return Err(BudgetRefusal::UnboundedOutput);
        };
        if self
            .total_token_bound
            .is_some_and(|bound| input_tokens.saturating_add(output_tokens) > bound)
        {
            return Err(BudgetRefusal::TotalTokenBound);
        }
        let input_budget = self
            .budgets
            .tokens
            .fresh_input
            .saturating_add(self.budgets.tokens.cache_write)
            .saturating_add(self.budgets.tokens.cache_read);
        let input_seen = self
            .observed
            .fresh_input
            .saturating_add(self.observed.cache_write)
            .saturating_add(self.observed.cache_read);
        if input_seen.saturating_add(input_tokens) > input_budget {
            return Err(BudgetRefusal::TokenBudget);
        }
        let output_ceiling = self.budgets.output_tokens.min(self.budgets.tokens.output);
        if self.observed.output.saturating_add(output_tokens) > output_ceiling {
            return Err(BudgetRefusal::OutputBudget);
        }
        let reservation = Reservation {
            attempt,
            exposure,
            warmup,
        };
        self.requests = self.requests.saturating_add(1);
        if warmup {
            self.warmup_requests = self.warmup_requests.saturating_add(1);
        }
        self.in_flight = Some(reservation);
        Ok(reservation)
    }

    /// The attempt's evidence arrived. With EVERY class reported it leaves
    /// the in-flight slot (or the unresolved set) and its classes are
    /// counted. With ANY class unreported its accounting is unresolved: it
    /// moves to (or stays in) the unresolved set with its reserved exposure,
    /// single-flight holds, and nothing is counted — an unknown is never
    /// folded as zero. Returns false for an attempt this ledger does not
    /// hold.
    pub fn reconcile(&mut self, attempt: AttemptId, usage: &ObservedUsage) -> bool {
        let Some(reported) = usage.known() else {
            let held = self.mark_unresolved(attempt) || self.unresolved.contains_key(&attempt);
            if held {
                self.unknown_usage.insert(attempt);
            }
            return held;
        };
        let held = match self.in_flight {
            Some(reservation) if reservation.attempt == attempt => {
                self.in_flight = None;
                true
            }
            _ => self.unresolved.remove(&attempt).is_some(),
        };
        if !held {
            return false;
        }
        self.unknown_usage.remove(&attempt);
        self.observed = self.observed.plus(&reported);
        true
    }

    /// The dispatcher never sent the in-flight attempt: its reservation is
    /// released with NO usage counted (nothing went upstream), and its
    /// request stays spent — an admitted attempt is never refunded. Returns
    /// false unless the attempt holds the in-flight slot (an attempt that
    /// was sent and is unresolved is never released this way).
    pub fn release_unsent(&mut self, attempt: AttemptId) -> bool {
        match self.in_flight {
            Some(reservation) if reservation.attempt == attempt => {
                self.in_flight = None;
                true
            }
            _ => false,
        }
    }

    /// The provider refused the attempt (authentication or rate) and
    /// reported no usage at all: nothing was served, so its reservation is
    /// released — from the in-flight slot, or from the unresolved set when
    /// the refusal lands late — with NO usage counted (observed stays as it
    /// was; the attempt is listed in [`Self::provider_refused`], never as an
    /// observed zero), and its request stays spent. Returns false for an
    /// attempt this ledger does not hold.
    pub fn release_refused(&mut self, attempt: AttemptId) -> bool {
        let held = match self.in_flight {
            Some(reservation) if reservation.attempt == attempt => {
                self.in_flight = None;
                true
            }
            _ => self.unresolved.remove(&attempt).is_some(),
        };
        if held {
            self.unknown_usage.remove(&attempt);
            self.provider_refused.insert(attempt);
        }
        held
    }

    /// The attempt's terminal state or accounting is unresolved (deadline
    /// cancellation requested, no evidence): it keeps its reserved exposure
    /// until reconciled, and single-flight holds while it is unresolved.
    pub fn mark_unresolved(&mut self, attempt: AttemptId) -> bool {
        match self.in_flight {
            Some(reservation) if reservation.attempt == attempt => {
                self.in_flight = None;
                self.unresolved.insert(attempt, reservation);
                true
            }
            _ => false,
        }
    }

    /// Unresolved attempts.
    pub fn unresolved(&self) -> Vec<AttemptId> {
        self.unresolved.keys().copied().collect()
    }

    /// Exposure kept until reconciliation: the in-flight attempt plus every
    /// unresolved one.
    pub fn residual_exposure(&self) -> ExposureSum {
        let mut sum = ExposureSum::default();
        if let Some(reservation) = &self.in_flight {
            sum.include(&reservation.exposure);
        }
        for reservation in self.unresolved.values() {
            sum.include(&reservation.exposure);
        }
        sum
    }

    /// The overshoot a measured stop may still incur: at most the ONE
    /// in-flight attempt, under the assumed model; the hidden charge stays
    /// unbounded while the coefficient is unknown.
    pub fn overshoot(&self) -> Overshoot {
        let exposure = self
            .in_flight
            .as_ref()
            .map(|reservation| reservation.exposure);
        Overshoot {
            in_flight_attempts: u32::from(exposure.is_some()),
            observable_exposure: exposure,
            label: BoundLabel::Measured,
            hidden_charge: HiddenCharge::UnknownCoefficient,
        }
    }

    /// A measured threshold crossed by observed evidence, if any.
    pub fn measured_stop(&self) -> Option<MeasuredCrossing> {
        // A zero budget admits no observed token of its class; a zero
        // observation never crosses anything.
        let crossed = |observed: u64, budget: u64| observed > 0 && observed >= budget;
        for class in TokenClass::ALL {
            if crossed(self.observed.get(class), self.budgets.tokens.get(class)) {
                return Some(MeasuredCrossing::Tokens(class));
            }
        }
        if crossed(self.observed.output, self.budgets.output_tokens) {
            return Some(MeasuredCrossing::Output);
        }
        None
    }
}

/// A measured threshold the evidence crossed (labelled `measured`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MeasuredCrossing {
    /// A token-class budget.
    Tokens(TokenClass),
    /// The output budget.
    Output,
}

impl MeasuredCrossing {
    /// Always `measured`.
    pub fn label(self) -> BoundLabel {
        BoundLabel::Measured
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budgets() -> Budgets {
        Budgets {
            requests: 3,
            elapsed_ms: 60_000,
            tokens: ClassTokens {
                fresh_input: 3_000,
                cache_write: 0,
                cache_read: 0,
                output: 300,
            },
            output_tokens: 300,
        }
    }

    fn bounded(input: u64, output: u64) -> Exposure {
        Exposure::Bounded {
            input_tokens: input,
            output_tokens: output,
        }
    }

    #[test]
    fn reservation_includes_the_next_attempts_conservative_exposure_and_overshoot_is_at_most_one_in_flight(
    ) {
        let mut ledger = BudgetLedger::new(budgets());
        // An adapter with no supported output limit cannot reserve.
        assert_eq!(
            ledger.reserve(AttemptId(1), Exposure::UnboundedOutput, false),
            Err(BudgetRefusal::UnboundedOutput)
        );
        assert_eq!(
            ledger.requests_spent(),
            0,
            "a refused reservation spends nothing"
        );
        // Warmup counts against the request budget.
        let first = ledger
            .reserve(AttemptId(1), bounded(1_000, 100), true)
            .expect("reserved");
        assert_eq!(first.exposure.total(), Some(1_100));
        assert_eq!((ledger.requests_spent(), ledger.warmup_requests()), (1, 1));
        assert_eq!(ledger.requests_remaining(), 2);
        // Single-flight: nothing else reserves while it is in flight.
        assert_eq!(
            ledger.reserve(AttemptId(2), bounded(10, 10), false),
            Err(BudgetRefusal::PriorAttemptUnresolved)
        );
        let overshoot = ledger.overshoot();
        assert_eq!(overshoot.in_flight_attempts, 1);
        assert_eq!(overshoot.observable_exposure, Some(bounded(1_000, 100)));
        assert_eq!(overshoot.label, BoundLabel::Measured);
        assert_eq!(overshoot.hidden_charge, HiddenCharge::UnknownCoefficient);
        assert_eq!(ledger.residual_exposure().attempts, 1);
        // Evidence with an unreported cache class: the accounting is
        // unresolved, so the reservation is KEPT (its exposure and the single
        // flight) and nothing is counted — never an observed zero.
        //
        // SABOTAGE ARM: fold the unreported classes as `unwrap_or(0)` in
        // `BudgetLedger::reconcile` — the residual exposure reads zero and
        // this reds.
        assert!(ledger.reconcile(
            AttemptId(1),
            &ObservedUsage {
                fresh_input: Some(1_000),
                cache_write: None,
                cache_read: Some(0),
                output: Some(90),
            }
        ));
        assert_eq!(ledger.unknown_usage(), vec![AttemptId(1)]);
        assert_eq!(ledger.unknown_usage_attempts(), 1);
        assert_eq!(ledger.overshoot().in_flight_attempts, 0);
        assert_eq!(ledger.unresolved(), vec![AttemptId(1)]);
        assert_eq!(
            ledger.residual_exposure(),
            ExposureSum {
                attempts: 1,
                input_tokens: 1_000,
                output_tokens: 100
            }
        );
        assert_eq!(*ledger.observed(), ClassTokens::default(), "nothing folded");
        assert_eq!(
            ledger.reserve(AttemptId(2), bounded(10, 10), false),
            Err(BudgetRefusal::PriorAttemptUnresolved)
        );
        // A repeat of the unknown changes nothing.
        assert!(ledger.reconcile(AttemptId(1), &ObservedUsage::default()));
        assert_eq!(ledger.unknown_usage_attempts(), 1);
        assert_eq!(ledger.residual_exposure().attempts, 1);
        // Real evidence reporting every class resolves it.
        assert!(ledger.reconcile(
            AttemptId(1),
            &ObservedUsage {
                fresh_input: Some(1_000),
                cache_write: Some(0),
                cache_read: Some(0),
                output: Some(90),
            }
        ));
        assert!(ledger.unknown_usage().is_empty());
        assert!(ledger.unresolved().is_empty());
        assert_eq!(ledger.residual_exposure(), ExposureSum::default());
        // The next reservation includes ITS conservative exposure: 1 000
        // seen + 2 500 ceiling passes the 3 000 input budget.
        assert_eq!(
            ledger.reserve(AttemptId(2), bounded(2_500, 10), false),
            Err(BudgetRefusal::TokenBudget)
        );
        assert_eq!(
            ledger.reserve(AttemptId(2), bounded(100, 250), false),
            Err(BudgetRefusal::OutputBudget)
        );
        ledger
            .reserve(AttemptId(2), bounded(1_000, 100), false)
            .expect("fits");
        // An unresolved attempt keeps its exposure and holds single-flight.
        assert!(ledger.mark_unresolved(AttemptId(2)));
        assert_eq!(ledger.unresolved(), vec![AttemptId(2)]);
        assert_eq!(
            ledger.residual_exposure(),
            ExposureSum {
                attempts: 1,
                input_tokens: 1_000,
                output_tokens: 100
            }
        );
        assert_eq!(ledger.overshoot().in_flight_attempts, 0);
        assert_eq!(
            ledger.reserve(AttemptId(3), bounded(1, 1), false),
            Err(BudgetRefusal::PriorAttemptUnresolved)
        );
        // Late evidence with NO usage at all keeps it unresolved, its
        // exposure kept and the single flight held.
        assert!(ledger.reconcile(AttemptId(2), &ObservedUsage::default()));
        assert_eq!(ledger.unresolved(), vec![AttemptId(2)]);
        assert_eq!(ledger.unknown_usage(), vec![AttemptId(2)]);
        assert_eq!(ledger.residual_exposure().attempts, 1);
        assert_eq!(
            ledger.reserve(AttemptId(3), bounded(1, 1), false),
            Err(BudgetRefusal::PriorAttemptUnresolved)
        );
        assert!(ledger.reconcile(
            AttemptId(2),
            &ObservedUsage {
                fresh_input: Some(1_000),
                cache_write: Some(0),
                cache_read: Some(0),
                output: Some(100),
            }
        ));
        ledger
            .reserve(AttemptId(3), bounded(1, 1), false)
            .expect("third");
        assert!(ledger.reconcile(
            AttemptId(3),
            &ObservedUsage {
                fresh_input: Some(1),
                cache_write: Some(0),
                cache_read: Some(0),
                output: Some(1),
            }
        ));
        assert_eq!(
            ledger.reserve(AttemptId(4), bounded(1, 1), false),
            Err(BudgetRefusal::RequestBudget)
        );
        assert_eq!(ledger.requests_spent(), 3);
    }

    #[test]
    fn an_unsent_attempt_releases_its_reservation_with_no_usage_and_its_request_stays_spent() {
        let mut ledger = BudgetLedger::new(budgets());
        ledger
            .reserve(AttemptId(1), bounded(1_000, 100), false)
            .expect("reserved");
        assert!(!ledger.release_unsent(AttemptId(2)), "not the in-flight id");
        assert!(ledger.release_unsent(AttemptId(1)));
        assert!(ledger.in_flight().is_none());
        assert_eq!(ledger.residual_exposure(), ExposureSum::default());
        assert_eq!(*ledger.observed(), ClassTokens::default());
        assert_eq!(
            ledger.requests_spent(),
            1,
            "the admitted request stays spent"
        );
        assert!(!ledger.release_unsent(AttemptId(1)), "released once");
        // A SENT attempt that is unresolved is never released unsent.
        ledger
            .reserve(AttemptId(2), bounded(1_000, 100), false)
            .expect("reserved");
        assert!(ledger.mark_unresolved(AttemptId(2)));
        assert!(!ledger.release_unsent(AttemptId(2)));
        assert_eq!(ledger.residual_exposure().attempts, 1);
        assert_eq!(ledger.requests_spent(), 2);
    }

    /// A provider refusal that reported no usage served nothing: it is
    /// released from the in-flight slot, or from the unresolved set when it
    /// lands late, with no usage counted and its request spent, and it is
    /// listed as refused — never as an observed zero, never held forever.
    #[test]
    fn a_provider_refused_attempt_is_released_with_no_usage_and_its_request_stays_spent() {
        let mut ledger = BudgetLedger::new(budgets());
        ledger
            .reserve(AttemptId(1), bounded(1_000, 100), false)
            .expect("reserved");
        assert!(!ledger.release_refused(AttemptId(2)), "not held");
        assert!(ledger.release_refused(AttemptId(1)));
        assert!(ledger.in_flight().is_none());
        assert_eq!(ledger.residual_exposure(), ExposureSum::default());
        assert_eq!(*ledger.observed(), ClassTokens::default());
        assert_eq!(ledger.provider_refused(), vec![AttemptId(1)]);
        assert!(ledger.unknown_usage().is_empty());
        assert_eq!(ledger.requests_spent(), 1, "the request stays spent");
        assert!(!ledger.release_refused(AttemptId(1)), "released once");
        // A refusal landing after the attempt went unresolved releases it.
        ledger
            .reserve(AttemptId(2), bounded(1_000, 100), false)
            .expect("reserved");
        assert!(ledger.mark_unresolved(AttemptId(2)));
        assert!(ledger.release_refused(AttemptId(2)));
        assert!(ledger.unresolved().is_empty());
        assert_eq!(ledger.residual_exposure(), ExposureSum::default());
        assert_eq!(ledger.provider_refused(), vec![AttemptId(1), AttemptId(2)]);
        assert_eq!(ledger.requests_spent(), 2);
        assert!(ledger
            .reserve(AttemptId(3), bounded(1_000, 100), false)
            .is_ok());
    }

    /// The plan's hard total-token bound is a HARD control: a reservation
    /// whose observable exposure would pass it is refused before dispatch
    /// and spends nothing; one that fits is admitted (E5 review round 3).
    ///
    /// SABOTAGE ARM: drop the `total_token_bound` check in
    /// `BudgetLedger::reserve` — the oversized reservation is admitted and
    /// this reds.
    #[test]
    fn a_reservation_past_the_hard_total_token_bound_is_refused_before_dispatch() {
        let mut ledger = BudgetLedger::new(budgets()).with_total_token_bound(Some(1_100));
        assert_eq!(ledger.total_token_bound(), Some(1_100));
        assert_eq!(
            ledger.reserve(AttemptId(1), bounded(1_000, 101), false),
            Err(BudgetRefusal::TotalTokenBound)
        );
        assert_eq!(
            ledger.requests_spent(),
            0,
            "a refused reservation spends nothing"
        );
        assert!(ledger.in_flight().is_none());
        let kept = ledger
            .reserve(AttemptId(1), bounded(1_000, 100), false)
            .expect("an exposure at the bound fits");
        assert_eq!(kept.exposure.total(), Some(1_100));
        assert_eq!(BudgetRefusal::TotalTokenBound.as_str(), "total_token_bound");
        // No bound pinned: the same exposure is held only to the budgets.
        let mut free = BudgetLedger::new(budgets());
        assert!(free
            .reserve(AttemptId(1), bounded(1_000, 101), false)
            .is_ok());
    }

    #[test]
    fn a_measured_crossing_is_labelled_measured() {
        let mut ledger = BudgetLedger::new(budgets());
        ledger
            .reserve(AttemptId(1), bounded(100, 100), false)
            .expect("reserved");
        assert!(ledger.reconcile(
            AttemptId(1),
            &ObservedUsage {
                fresh_input: Some(100),
                cache_write: Some(0),
                cache_read: Some(0),
                // Hidden accounting overshot the output limit sent.
                output: Some(400),
            }
        ));
        let crossing = ledger.measured_stop().expect("crossed");
        assert_eq!(crossing, MeasuredCrossing::Tokens(TokenClass::Output));
        assert_eq!(crossing.label().as_str(), "measured");
    }
}
