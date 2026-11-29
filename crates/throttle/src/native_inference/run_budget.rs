//! Per-commission inference budget admission at the native dispatch point.
//!
//! The authority reads settled facts from the mounted usage store and keeps
//! only open reservations in memory. A daemon restart therefore retains all
//! settled spend and drops the reservations. A call cut by the stop leaves
//! no fact; with claim rows mounted ([`ClaimRows`], VIBE-3660a) its claim
//! row, served with no outcome, refuses the commission's next call instead
//! of being read as zero.
//!
//! The ledger is read with no lock held and the reservations are looked at
//! afterwards. An admission takes the two as one observation only when no
//! reservation of its key was settled in between; otherwise it reads again
//! ([`LEDGER_READS_MAX`]).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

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

use super::{NativeRouteContext, PersonalUsageSink, UsageFact};

/// The refusal detail for a commission ceiling that would be exceeded.
pub const REFUSED_DETAIL: &str = "commission_budget_refused";
/// The refusal detail for a call whose own model has no price, under a
/// strict policy or where an API-key account could serve it. It means that
/// and nothing else: an earlier call of the run with no recorded amount has
/// a word of its own ([`CALL_NO_AMOUNT_DETAIL`]).
pub const UNPRICED_DETAIL: &str = "commission_budget_unpriced";
/// The refusal detail for a run whose spending could not be read
/// (VIBE-3368), or could not be read as of one moment with its
/// reservations ([`LEDGER_READS_MAX`], VIBE-3523).
/// A word of its own: it does not begin with [`REFUSED_DETAIL`], so a reader
/// that matches that word's beginning does not take "could not read" for
/// "over budget". Nothing follows it on the wire.
pub const UNREAD_DETAIL: &str = "commission_budget_unread";
/// The refusal detail for a commission with a served call whose outcome
/// and usage were never recorded (VIBE-3660a): a call that was under way
/// when the model service stopped. Its cost is unknown, never zero, so the
/// commission starts no further call; a new commission does. It names no
/// price and offers no raise (rocket-review's condition).
pub const CALL_UNSETTLED_DETAIL: &str = "commission_call_unsettled";
/// The refusal detail for a commission with an earlier API-key call that
/// ended with no recorded amount and that no hold of this daemon counts
/// (VIBE-3651; after a restart every such call). Its cost is unknown, never
/// zero, so the commission starts no further call; a new commission does.
/// For a person it is the same state as [`CALL_UNSETTLED_DETAIL`], a cost of
/// this run is unknown, reached by another road, and a reader tells the two
/// roads apart by the word (the contract's owner admitted it, 25 November
/// 2026). It was [`UNPRICED_DETAIL`], which blamed a missing price.
pub const CALL_NO_AMOUNT_DETAIL: &str = "commission_call_no_amount";

/// The served calls of a commission whose outcome is not recorded
/// (VIBE-3660a): their claim rows, written before dispatch, with route
/// `served` and outcome NULL. On a personal install they are the state
/// store's (`StateStore`); the gate reads them before its usage snapshot.
pub trait ClaimRows: std::fmt::Debug + Send + Sync + 'static {
    /// The request ids of `commission_id`'s served calls with no outcome,
    /// in counting `scope` (`local`, or an organization's id).
    fn unsettled_served(&self, scope: &str, commission_id: &str) -> Result<Vec<String>, String>;

    /// The served calls with no outcome whose commission begins with
    /// `commission_prefix`, in counting `scope`: each call's commission and
    /// request id, in that order, at most `limit` (VIBE-3831). The trial
    /// gate reads a campaign's cut calls through it; a reader that cannot
    /// answer errs, and the gate then refuses.
    fn unsettled_served_under(
        &self,
        scope: &str,
        commission_prefix: &str,
        limit: u32,
    ) -> Result<Vec<(String, String)>, String>;
}

/// How many times one admission reads the ledger at most: once, and again
/// each time a reservation of the same key was settled while it read (bug
/// hunt A1, VIBE-3523). Past that the call is refused with
/// [`UNREAD_DETAIL`] and no figures.
pub const LEDGER_READS_MAX: usize = 4;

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
    /// A team's call. The team budget settles it and the team path writes
    /// its fact, so this gate holds its reservation only while the call is
    /// open and keeps nothing afterwards (the limit is VIBE-3245).
    TeamSettled,
}

/// What is known of a kept reservation's call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeptCall {
    /// Its usage fact was written and carries no amount.
    FactWithoutAmount,
    /// No usage fact was written for it (the caller hung up, or the store
    /// refused the fact).
    NoFact,
}

/// The run budget's reservation for one call, in micro-dollars (VIBE-3167,
/// VIBE-3433): the list price of `output_limit` output tokens, the most the
/// provider may write for the request, and of the prompt, estimated at four
/// body bytes a token and priced at the cache-write rate the request
/// selected, the most expensive prompt class. So one long answer cannot cost
/// more than was reserved for it on the output side. Zero for a model with
/// no price: the gate treats that as a call it cannot count.
///
/// The team budget's hold is another rule (the paid lane's own smaller
/// figure) and is not this function's.
pub fn reservation_micros(
    model: &str,
    fast: bool,
    cache_ttl: crate::pricing::RequestedCacheTtl,
    body_len: u64,
    output_limit: u64,
) -> u64 {
    crate::pricing::overflow_reservation_usd_for_ttl(
        model,
        fast,
        cache_ttl,
        crate::pricing::reservation_prompt_tokens(body_len),
        output_limit,
        output_limit,
    )
    .and_then(|usd| hv_contracts::money::usd_to_micros(usd).ok())
    .map_or(0, |micros| micros.0)
}

/// Whether a call the serve loop answered WITHOUT a stream may still be
/// billed (the security reviewer's R1 on VIBE-3167): one of its attempts was
/// sent and no response head came back (its header stage ended `timeout` or
/// `transport`), or the serve loop replaced an attempt before any content
/// reached the route (`parked`). A provider that answered with a status
/// generated nothing, and a call with no attempt was never sent: neither is
/// unanswered.
pub fn sent_and_unanswered(attempts: &[super::NativeAttempt]) -> bool {
    attempts.iter().any(|attempt| {
        attempt.parked
            || matches!(
                attempt.header_stage.as_deref(),
                Some("timeout" | "transport")
            )
    })
}

/// What becomes of a call's reservation when its body has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// Released: the ledger counts the call, or another authority does.
    Release,
    /// Kept against the ceiling while the daemon runs.
    Keep(KeptCall),
}

/// The settlement of a call by what the usage sink did with its fact and by
/// whether an API key served it (VIBE-3167).
pub fn settlement(fact: Option<UsageFact>, served_on_api_key: bool) -> Settlement {
    match (fact, served_on_api_key) {
        // The ledger counts the amount; or the call is a team's, which the
        // team budget settles; or no API key served it.
        (Some(UsageFact::WithAmount | UsageFact::NotThisWriter), _) | (_, false) => {
            Settlement::Release
        }
        (Some(UsageFact::WithoutAmount), true) => Settlement::Keep(KeptCall::FactWithoutAmount),
        // No fact exists: the store refused it, or the stream never asked.
        (Some(UsageFact::NotWritten) | None, true) => Settlement::Keep(KeptCall::NoFact),
    }
}

/// The in-memory authority shared by all local socket connections.
#[derive(Clone)]
pub struct RunBudgetMount(pub Arc<RunBudgetGate>);

impl std::fmt::Debug for RunBudgetMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RunBudgetMount")
    }
}

/// What keys a budget's ledger and its reservations (VIBE-3289): the
/// commission where the request names one, else the session. Two arms, so a
/// session's id can never meet a commission's id in the gate's maps.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum BudgetKey {
    /// A commission id.
    Commission(String),
    /// A native session id's 128 bits in canonical UUID text, the form the
    /// fact writer stores and the session's ledger is asked with. TEST-ONLY
    /// (VIBE-3690 member 3, rocket-review's S2): the fact's session is the
    /// caller's unsigned word, so no production budget is keyed by it until
    /// a later member binds the session to something the service knows; a
    /// session budget on an unsigned word could be stepped around by naming
    /// another session.
    #[cfg(test)]
    Session(String),
}

impl BudgetKey {
    fn commission(commission_id: &str) -> Self {
        Self::Commission(commission_id.to_owned())
    }
}

/// Per-daemon reservations keyed by commission, or by session where a
/// budgeted request names no commission.
pub struct RunBudgetGate {
    usage: Arc<dyn PersonalUsageSink>,
    /// The claim rows a commission's unsettled calls are read from
    /// (VIBE-3660a); none where the mount has no claim store.
    claims: Option<Arc<dyn ClaimRows>>,
    held: Mutex<Held>,
}

/// Both kinds of reservation behind one lock, so a call moving from open to
/// kept is never seen in neither.
#[derive(Default)]
struct Held {
    /// Calls in flight.
    open: HashMap<BudgetKey, u64>,
    /// How many calls are in flight (VIBE-3651): a call's fact can be
    /// written while its hold is still open, and that call is held.
    open_calls: HashMap<BudgetKey, u64>,
    /// Calls that ended with no amount where an API key can serve
    /// (VIBE-3167): counted against the ceiling while the daemon runs.
    kept: HashMap<BudgetKey, Kept>,
    /// The keys whose ledger an admission is reading now (VIBE-3523). A key
    /// is here only while an admission of it reads.
    watched: HashMap<BudgetKey, Watch>,
    /// The request ids of the calls this daemon holds in flight, by key
    /// (VIBE-3660a): recorded at admission, BEFORE the call's claim row is
    /// committed, so no claim row of this daemon's is read without its id
    /// held; removed when the hold ends. Calls are told apart by id, never
    /// by a count (D1).
    open_ids: HashMap<BudgetKey, HashSet<String>>,
    /// The request ids of the kept calls (VIBE-3167), whose kept
    /// reservation already counts them: their claim rows are not counted
    /// again as unsettled.
    kept_ids: HashMap<BudgetKey, HashSet<String>>,
}

/// One key under watch: the admissions reading its ledger now, and how many
/// reservations of the key were released or kept since the first of them
/// began.
#[derive(Clone, Copy, Default)]
struct Watch {
    admissions: u64,
    settled: u64,
}

#[derive(Clone, Copy, Default)]
struct Kept {
    micros: u64,
    /// The kept calls whose usage fact was written (with no amount).
    fact_calls: u64,
}

impl Held {
    fn reserved(&self, key: &BudgetKey) -> u64 {
        self.open
            .get(key)
            .copied()
            .unwrap_or_default()
            .saturating_add(self.kept.get(key).map_or(0, |kept| kept.micros))
    }

    fn close(&mut self, key: &BudgetKey, reserved: u64) {
        let current = self.open.get(key).copied().unwrap_or_default();
        if current <= reserved {
            self.open.remove(key);
        } else {
            self.open.insert(key.clone(), current - reserved);
        }
        let calls = self.open_calls.get(key).copied().unwrap_or_default();
        if calls <= 1 {
            self.open_calls.remove(key);
        } else {
            self.open_calls.insert(key.clone(), calls - 1);
        }
    }

    /// The API-key calls of `key` that ended with no amount and that no
    /// hold of this daemon counts (VIBE-3651): the ledger's count, less the
    /// kept calls with a fact and the calls still in flight, any of which
    /// may have written its fact already. After a restart nothing is held,
    /// so every such call is unheld.
    fn unheld_api_key_calls(&self, key: &BudgetKey, ledger: &RunLedger) -> u64 {
        let kept = self.kept.get(key).map_or(0, |kept| kept.fact_calls);
        let open = self.open_calls.get(key).copied().unwrap_or_default();
        ledger
            .api_key_unpriced_calls
            .saturating_sub(kept)
            .saturating_sub(open)
    }

    /// An admission of `key` is about to read the ledger: put the key under
    /// watch and answer its count of settled reservations.
    fn watch(&mut self, key: &BudgetKey) -> u64 {
        let watch = self.watched.entry(key.clone()).or_default();
        watch.admissions = watch.admissions.saturating_add(1);
        watch.settled
    }

    /// The admission has read: answer the count again, and end the watch
    /// when no admission of the key is left reading. `None` when the key is
    /// under no watch, which no caller's order allows.
    fn unwatch(&mut self, key: &BudgetKey) -> Option<u64> {
        let watch = self.watched.get_mut(key)?;
        let settled = watch.settled;
        watch.admissions = watch.admissions.saturating_sub(1);
        if watch.admissions == 0 {
            self.watched.remove(key);
        }
        Some(settled)
    }

    /// A reservation of `key` was released or kept: an admission that is
    /// reading the key's ledger must not take that reading and the
    /// reservations it finds afterwards as of one moment.
    /// The ids among `unsettled` (claim rows of `key` with no outcome and
    /// no fact) that no hold of this daemon counts: neither in flight nor
    /// kept (VIBE-3660a).
    fn unheld_unsettled(&self, key: &BudgetKey, unsettled: &[String]) -> usize {
        let open = self.open_ids.get(key);
        let kept = self.kept_ids.get(key);
        unsettled
            .iter()
            .filter(|id| {
                !open.is_some_and(|ids| ids.contains(*id))
                    && !kept.is_some_and(|ids| ids.contains(*id))
            })
            .count()
    }

    /// The call `id` of `key` is no longer in flight.
    fn forget_open(&mut self, key: &BudgetKey, id: &str) {
        if let Some(ids) = self.open_ids.get_mut(key) {
            ids.remove(id);
            if ids.is_empty() {
                self.open_ids.remove(key);
            }
        }
    }

    fn settled(&mut self, key: &BudgetKey) {
        if let Some(watch) = self.watched.get_mut(key) {
            watch.settled = watch.settled.wrapping_add(1);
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
            claims: None,
            held: Mutex::new(Held::default()),
        }
    }

    /// [`Self::new`] with the claim rows of this home (VIBE-3660a), so a
    /// commission's call cut by a stop is counted.
    pub fn with_claims(usage: Arc<dyn PersonalUsageSink>, claims: Arc<dyn ClaimRows>) -> Self {
        Self {
            usage,
            claims: Some(claims),
            held: Mutex::new(Held::default()),
        }
    }

    /// [`Self::admit_for`] for the call whose request id is `request_id`
    /// (VIBE-3660a): the gate knows the calls it holds by their ids.
    pub fn admit_for_request(
        self: &Arc<Self>,
        scope: &str,
        commission_id: &str,
        request_id: &str,
        budget: &RunBudget,
        reserve_micros: u64,
        pool: PoolBilling,
    ) -> Result<RunHold, InferenceError> {
        self.admit_keyed_with(
            scope,
            &BudgetKey::commission(commission_id),
            budget,
            reserve_micros,
            pool,
            Some(request_id),
        )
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
        self.admit_keyed(
            scope,
            &BudgetKey::commission(commission_id),
            budget,
            reserve_micros,
            pool,
        )
    }

    /// [`Self::admit_for`] under either key (VIBE-3289). A commission's key
    /// reads the commission's ledger. A session's key reads the session's
    /// ledger, which sums every fact of the session, a commission's facts
    /// inside it included. Reservations are held under the one key the call
    /// was admitted with.
    pub fn admit_keyed(
        self: &Arc<Self>,
        scope: &str,
        key: &BudgetKey,
        budget: &RunBudget,
        reserve_micros: u64,
        pool: PoolBilling,
    ) -> Result<RunHold, InferenceError> {
        self.admit_keyed_with(scope, key, budget, reserve_micros, pool, None)
    }

    /// [`Self::admit_keyed`] for the call `request_id` when it is known
    /// (VIBE-3660a). With claim rows mounted and a commission's key, the
    /// commission's served calls with no outcome are read FIRST, then the
    /// ledger and which of them have a fact in ONE snapshot
    /// (rocket-review's order condition), and a call this daemon neither
    /// holds nor keeps refuses the next call by
    /// [`CALL_UNSETTLED_DETAIL`].
    fn admit_keyed_with(
        self: &Arc<Self>,
        scope: &str,
        key: &BudgetKey,
        budget: &RunBudget,
        reserve_micros: u64,
        pool: PoolBilling,
        request_id: Option<&str>,
    ) -> Result<RunHold, InferenceError> {
        let (ledger, unsettled, mut held) = match (&self.claims, key) {
            (Some(claims), BudgetKey::Commission(commission_id)) => {
                self.read_with_claims(scope, key, claims.as_ref(), commission_id)?
            }
            _ => {
                let (ledger, held) = self.read_as_of_one_moment(scope, key)?;
                (ledger, Vec::new(), held)
            }
        };
        let reserved = held.reserved(key);
        let no_price_refused = reserve_micros == 0
            && (budget.unpriced == RunUnpriced::Refuse || pool == PoolBilling::ApiKeyCanServe);
        // An API-key call that ended with no amount is never read as zero
        // (VIBE-3651). While this daemon holds its reservation it counts at
        // that reservation; once no hold counts it (the daemon restarted),
        // its amount is unknown and the commission's next call is refused
        // by that road's own word. It is asked first: an unknown cost of an
        // earlier call holds the run whatever the next call is.
        let unheld = held.unheld_api_key_calls(key, &ledger) > 0;
        if unheld {
            return Err(InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                scope: CapacityScope::Person,
                retry_after_ms: None,
                detail: short(CALL_NO_AMOUNT_DETAIL),
                run_budget: Some(Self::state(budget, &ledger, &held, key)),
            });
        }
        // The call's own model has no price.
        if no_price_refused {
            return Err(InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                scope: CapacityScope::Person,
                retry_after_ms: None,
                detail: short(UNPRICED_DETAIL),
                run_budget: Some(Self::state(budget, &ledger, &held, key)),
            });
        }
        // VIBE-3660a: a served call of the commission whose outcome and
        // usage were never recorded, and that no hold of this daemon counts
        // (after a restart, a call cut by the stop), has an unknown cost,
        // never zero: the commission starts no further call.
        if held.unheld_unsettled(key, &unsettled) > 0 {
            return Err(InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                scope: CapacityScope::Person,
                retry_after_ms: None,
                detail: short(CALL_UNSETTLED_DETAIL),
                run_budget: Some(Self::state(budget, &ledger, &held, key)),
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
                run_budget: Some(Self::state(budget, &ledger, &held, key)),
            });
        }
        if reserve_micros > 0 {
            let open = held.open.entry(key.clone()).or_default();
            *open = open.saturating_add(reserve_micros);
            let calls = held.open_calls.entry(key.clone()).or_default();
            *calls = calls.saturating_add(1);
        }
        if let Some(id) = request_id {
            held.open_ids
                .entry(key.clone())
                .or_default()
                .insert(id.to_owned());
        }
        Ok(RunHold {
            gate: self.clone(),
            key: key.clone(),
            reserved: reserve_micros,
            pool,
            dispatched: None,
            request_id: request_id.map(str::to_owned),
        })
    }

    /// The ledger of `key` and the lock on the reservations, as of one
    /// moment (VIBE-3523). The ledger is read with no lock held, so that a
    /// slow store holds up no other key. A call of the key that ends during
    /// that read can be in neither figure: its fact written after the read,
    /// its reservation released before the lock. So the key is watched
    /// while it is read, and when a reservation of it was released or kept
    /// meanwhile the ledger is read again, at most [`LEDGER_READS_MAX`]
    /// times in all. Past that the call is refused as for a ledger that
    /// cannot be read: fail closed, with no figures. Another key's
    /// reservations start no second read.
    ///
    /// The other order stays as it was: a call whose fact is written and
    /// whose reservation is still held is in both figures until its body
    /// ends. That sum is too high, never too low.
    fn read_as_of_one_moment(
        &self,
        scope: &str,
        key: &BudgetKey,
    ) -> Result<(RunLedger, MutexGuard<'_, Held>), InferenceError> {
        self.read_watched(key, "the commission ledger", || match key {
            BudgetKey::Commission(commission_id) => {
                self.usage.commission_ledger(scope, commission_id)
            }
            #[cfg(test)]
            BudgetKey::Session(session_id) => self.usage.session_ledger(scope, session_id),
        })
    }

    /// [`Self::read_as_of_one_moment`] with the commission's unsettled claim
    /// rows (VIBE-3660a): the claim rows are read FIRST, then the ledger and
    /// which of those ids have a fact in one snapshot of the usage store,
    /// so a fact landing at any moment is counted once: in the ledger, or
    /// as unsettled. Answers the ledger, the ids with no fact, and the lock.
    /// A claim store or a usage reader that cannot answer refuses as
    /// unread: fail closed.
    fn read_with_claims(
        &self,
        scope: &str,
        key: &BudgetKey,
        claims: &dyn ClaimRows,
        commission_id: &str,
    ) -> Result<(RunLedger, Vec<String>, MutexGuard<'_, Held>), InferenceError> {
        let ((ledger, ids, with_fact), held) =
            self.read_watched(key, "the commission's claims or ledger", || {
                claims
                    .unsettled_served(scope, commission_id)
                    .and_then(|ids| {
                        self.usage
                            .commission_ledger_with_facts(scope, commission_id, &ids)
                            .map(|(ledger, with_fact)| (ledger, ids, with_fact))
                    })
            })?;
        let unsettled = ids
            .into_iter()
            .filter(|id| !with_fact.contains(id))
            .collect();
        Ok((ledger, unsettled, held))
    }

    /// The one watched read both readings above share: `read` runs with no
    /// lock held while `key` is watched, and its answer is taken with the
    /// lock only when no reservation of `key` was released or kept
    /// meanwhile; otherwise it runs again, at most [`LEDGER_READS_MAX`]
    /// times in all. A read that fails, or a key that keeps settling,
    /// refuses as unread with no figures: fail closed. The store's own text
    /// stays here: a refusal and a log line hold closed words, never
    /// another layer's sentence (VIBE-3368).
    fn read_watched<T>(
        &self,
        key: &BudgetKey,
        what: &'static str,
        mut read: impl FnMut() -> Result<T, String>,
    ) -> Result<(T, MutexGuard<'_, Held>), InferenceError> {
        for _ in 0..LEDGER_READS_MAX {
            let before = self.lock().watch(key);
            let answer = read();
            let mut held = self.lock();
            let after = held.unwatch(key);
            let answer = answer.map_err(|_store_text| {
                tracing::warn!("{what} could not be read; the budgeted call is refused");
                unread()
            })?;
            if after == Some(before) {
                return Ok((answer, held));
            }
        }
        tracing::warn!(
            "the commission's reservations kept settling while its ledger was read; the budgeted call is refused"
        );
        Err(unread())
    }

    fn lock(&self) -> MutexGuard<'_, Held> {
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The reservations kept for calls that ended with no amount.
    pub fn kept_reserved(&self, commission_id: &str) -> u64 {
        self.kept_reserved_of(&BudgetKey::commission(commission_id))
    }

    /// [`Self::kept_reserved`] under either key.
    pub fn kept_reserved_of(&self, key: &BudgetKey) -> u64 {
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .kept
            .get(key)
            .map_or(0, |kept| kept.micros)
    }

    /// The kept calls of a commission whose usage fact was written.
    pub fn kept_fact_calls(&self, commission_id: &str) -> u64 {
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .kept
            .get(&BudgetKey::commission(commission_id))
            .map_or(0, |kept| kept.fact_calls)
    }

    fn keep(&self, key: &BudgetKey, reserved: u64, call: KeptCall, id: Option<String>) {
        if reserved == 0 {
            self.forget(key, id.as_deref());
            return;
        }
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        held.close(key, reserved);
        if let Some(id) = id {
            held.forget_open(key, &id);
            held.kept_ids.entry(key.clone()).or_default().insert(id);
        }
        let kept = held.kept.entry(key.clone()).or_default();
        kept.micros = kept.micros.saturating_add(reserved);
        if call == KeptCall::FactWithoutAmount {
            kept.fact_calls = kept.fact_calls.saturating_add(1);
        }
        held.settled(key);
    }

    fn state(
        budget: &RunBudget,
        ledger: &RunLedger,
        held: &Held,
        key: &BudgetKey,
    ) -> RunBudgetState {
        let kept_fact_calls = held.kept.get(key).map_or(0, |kept| kept.fact_calls);
        RunBudgetState {
            ceiling_micro_usd: budget.ceiling_micro_usd,
            settled_micro_usd: MicroDollars(ledger.settled_micros),
            estimated_micro_usd: MicroDollars(ledger.estimated_micros),
            reserved_micro_usd: MicroDollars(held.reserved(key)),
            unpriced_calls: ledger.unpriced_calls.saturating_add(ledger.unchecked_calls),
            priced_calls: ledger.counted_calls,
            // The API-key facts with no amount, less the ones whose
            // reservation this daemon still keeps.
            unpriced_unheld_calls: ledger
                .api_key_unpriced_calls
                .saturating_sub(kept_fact_calls),
        }
    }

    fn release(&self, key: &BudgetKey, reserved: u64, id: Option<String>) {
        if reserved == 0 {
            self.forget(key, id.as_deref());
            return;
        }
        let mut held = self.lock();
        held.close(key, reserved);
        if let Some(id) = id {
            held.forget_open(key, &id);
        }
        held.settled(key);
    }

    /// A hold with nothing reserved ended: its call is no longer in flight.
    fn forget(&self, key: &BudgetKey, id: Option<&str>) {
        if let Some(id) = id {
            self.lock().forget_open(key, id);
        }
    }

    /// The currently open reservation for tests and receipt diagnostics.
    pub fn open_reserved(&self, commission_id: &str) -> u64 {
        self.open_reserved_of(&BudgetKey::commission(commission_id))
    }

    /// [`Self::open_reserved`] under either key.
    pub fn open_reserved_of(&self, key: &BudgetKey) -> u64 {
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .open
            .get(key)
            .copied()
            .unwrap_or_default()
    }
}

/// One open reservation. Dropped before the call was sent, or on a pool where
/// nothing is billed per call, it releases the reservation. Dropped after the
/// call was sent where an API key can serve and nothing is known of its
/// fact, it keeps it. A caller's hang-up mid-stream does not drop it at
/// once: [`settle_when_body_ends`] holds it until the call's fact is noted
/// (VIBE-3219).
pub struct RunHold {
    gate: Arc<RunBudgetGate>,
    key: BudgetKey,
    reserved: u64,
    /// The billing the call was admitted under.
    pool: PoolBilling,
    dispatched: Option<PoolBilling>,
    /// The call's request id where admission knew it (VIBE-3660a).
    request_id: Option<String>,
}

impl std::fmt::Debug for RunHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunHold")
            .field("key", &self.key)
            .field("reserved", &self.reserved)
            .finish()
    }
}

impl RunHold {
    /// Release this hold exactly once.
    pub fn release(mut self) {
        let reserved = std::mem::take(&mut self.reserved);
        let id = self.request_id.take();
        self.gate.release(&self.key, reserved, id);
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
        let id = self.request_id.take();
        self.gate.keep(&self.key, reserved, call, id);
    }

    /// Apply the settlement of the call's ended body. A team's call is
    /// released whatever the sink answered: the team budget settles it, and
    /// the interrupted-call writer leaves a personal fact for any identity.
    pub fn settle(self, settlement: Settlement) {
        match (self.pool, settlement) {
            (PoolBilling::TeamSettled, _) | (_, Settlement::Release) => self.release(),
            (_, Settlement::Keep(call)) => self.keep(call),
        }
    }
}

impl Drop for RunHold {
    fn drop(&mut self) {
        let id = self.request_id.take();
        if self.reserved == 0 {
            self.gate.forget(&self.key, id.as_deref());
            return;
        }
        let reserved = std::mem::take(&mut self.reserved);
        match self.dispatched {
            Some(PoolBilling::ApiKeyCanServe) => {
                self.gate.keep(&self.key, reserved, KeptCall::NoFact, id);
            }
            Some(PoolBilling::SubscriptionOnly | PoolBilling::TeamSettled) | None => {
                self.gate.release(&self.key, reserved, id);
            }
        }
    }
}

/// How long a cut call's reservation waits for the call's fact to be noted
/// (VIBE-3219): the interrupted fact of a call its caller hung up on is
/// written off the stream, after the bounded wait for the serving attempt's
/// record ([`super::ATTEMPT_RECORD_WAIT`]) and one store write. The
/// reservation stays open, and so counted against the ceiling, for as long.
pub const CUT_FACT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The hold of a streamed call, settled when the body ends. Dropped before
/// that (the caller hung up mid-stream) it does not let go at once: where
/// the stream has a usage sink, the call's interrupted fact is on its way,
/// and the reservation is settled by that fact, as a body that ended is. So
/// a cut call is never counted as a call "with no fact" beside a fact that
/// exists. Where no fact is expected, none is noted in [`CUT_FACT_WAIT`], no
/// serving attempt is on record or no runtime is at hand, the hold is
/// dropped and keeps or releases by its own rule ([`RunHold`]'s drop).
struct HoldAtEnd {
    hold: Option<RunHold>,
    context: Arc<NativeRouteContext>,
}

impl HoldAtEnd {
    /// The body ended: settle by the fact the stream noted.
    fn settle(&mut self) {
        if let Some(hold) = self.hold.take() {
            hold.settle(settlement(
                self.context.usage_fact(),
                self.context.served_on_api_key(),
            ));
        }
    }
}

impl Drop for HoldAtEnd {
    fn drop(&mut self) {
        let Some(hold) = self.hold.take() else {
            return;
        };
        if !self.context.usage_fact_expected() {
            // `hold` is dropped here, by its own rule.
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let context = self.context.clone();
        runtime.spawn(async move {
            let fact = context.usage_fact_within(CUT_FACT_WAIT).await;
            let served = context
                .attempts()
                .iter()
                .rev()
                .find(|attempt| attempt.serves())
                .map(super::NativeAttempt::capacity_class);
            match (fact, served) {
                (Some(fact), Some(class)) => hold.settle(settlement(
                    Some(fact),
                    class == hv_contracts::ports::inference::CapacityClass::ApiKey,
                )),
                // No fact in time, or no serving attempt on record: the
                // hold's own rule, which keeps where an API key can serve.
                _ => drop(hold),
            }
        });
    }
}

/// Settle `hold` after the response body ends, by how the call ended
/// (VIBE-3167). Its usage fact carries an amount: the reservation is
/// released and the ledger counts the amount. An API key served the call and
/// its fact carries no amount (an interrupted call, a cache write, a speed
/// asked), or no fact was written: the reservation is kept. Any other
/// capacity: released, as before. A wrapper dropped early (the caller hung
/// up) is settled the same way once the cut call's fact is noted, bounded
/// by [`CUT_FACT_WAIT`] (VIBE-3219).
pub fn settle_when_body_ends(
    response: Response,
    hold: RunHold,
    context: Arc<NativeRouteContext>,
) -> Response {
    let (parts, body) = response.into_parts();
    let mut data = body.into_data_stream();
    // Made outside the stream, so that a body dropped before its first poll
    // goes through it too.
    let mut at_end = HoldAtEnd {
        hold: Some(hold),
        context,
    };
    let stream = async_stream::stream! {
        while let Some(chunk) = data.next().await {
            yield chunk;
        }
        at_end.settle();
    };
    Response::from_parts(parts, Body::from_stream(stream))
}

impl PoolBilling {
    /// The word the request record keeps for this billing (migration 0018,
    /// `dispatch_billing`): the store's own three, in its CHECK.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::SubscriptionOnly => "subscription_only",
            Self::ApiKeyCanServe => "api_key_can_serve",
            Self::TeamSettled => "team_settled",
        }
    }

    /// The billing of the pool that serves the call of `context`.
    pub fn of(context: &NativeRouteContext) -> Self {
        if context.identity().organization.is_some() {
            Self::TeamSettled
        } else if context.api_key_can_serve() {
            Self::ApiKeyCanServe
        } else {
            Self::SubscriptionOnly
        }
    }
}

/// The refusal of a budgeted call whose ledger gave no reading to decide
/// on. No figures: an unknown figure is never written as zero.
fn unread() -> InferenceError {
    InferenceError::Capacity {
        cause: CapacityCause::CommissionBudget,
        scope: CapacityScope::Person,
        retry_after_ms: None,
        detail: short(UNREAD_DETAIL),
        run_budget: None,
    }
}

fn short(detail: &str) -> ShortText {
    ShortText::new(detail)
        .unwrap_or_else(|_| ShortText::new(REFUSED_DETAIL).expect("static detail"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ended(header_stage: Option<&str>, parked: bool, status: u16) -> super::super::NativeAttempt {
        super::super::NativeAttempt {
            request_id: "0b9d1c2e-5a6f-4c3d-9e8f-001122334455".to_owned(),
            operation_id: "0192a4c2-7d3e-7a10-8b2c-000000000001".to_owned(),
            upstream_attempt: 1,
            account: "main".to_owned(),
            paid: false,
            api_key: true,
            model: "claude-haiku-5-5".to_owned(),
            status,
            duration_ms: 0,
            recorded_ms: 0,
            settlement: crate::inference_outcome::SettlementStatus::Unknown,
            settled_micros: None,
            before: (None, None),
            after: (None, None),
            parked,
            header_stage: header_stage.map(str::to_owned),
            usage: None,
        }
    }

    /// The security reviewer's R1: which calls answered without a stream may
    /// still be billed. Each case is one attempt list and the answer.
    #[test]
    fn a_call_is_unanswered_only_when_an_attempt_was_sent_and_no_head_came_back() {
        let cases: [(&str, Vec<super::super::NativeAttempt>, bool); 6] = [
            ("no attempt: the call was never sent", Vec::new(), false),
            (
                "the provider answered a refusal",
                vec![ended(Some("http_400"), false, 400)],
                false,
            ),
            (
                "no head within the time budget",
                vec![ended(Some("timeout"), false, 0)],
                true,
            ),
            (
                "the connection ended before a head",
                vec![ended(Some("transport"), false, 0)],
                true,
            ),
            (
                "an answered refusal after an unanswered attempt",
                vec![
                    ended(Some("transport"), false, 0),
                    ended(Some("http_529"), false, 529),
                ],
                true,
            ),
            (
                "an attempt replaced before any content",
                vec![ended(None, true, 200)],
                true,
            ),
        ];
        for (case, attempts, expected) in cases {
            assert_eq!(
                sent_and_unanswered(&attempts),
                expected,
                "OBSERVED the answer for the case \"{case}\"; EXPECTED {expected}"
            );
        }
    }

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
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn record_interrupted(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<hv_contracts::ports::inference::CapacityClass>,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn commission_ledger(&self, _scope: &str, _commission: &str) -> Result<RunLedger, String> {
            Ok(self.row)
        }
    }

    /// A ledger whose row a test changes between admissions: the fact of a
    /// call written while its hold is still open (VIBE-3651).
    #[derive(Debug, Default)]
    struct SwitchLedger {
        row: Mutex<RunLedger>,
    }

    impl SwitchLedger {
        fn set(&self, row: RunLedger) {
            *self.row.lock().unwrap() = row;
        }
    }

    impl PersonalUsageSink for SwitchLedger {
        fn record(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _outcome: &hv_contracts::ports::inference::InferenceOutcome,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn record_interrupted(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<hv_contracts::ports::inference::CapacityClass>,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn commission_ledger(&self, _scope: &str, _commission: &str) -> Result<RunLedger, String> {
            Ok(*self.row.lock().unwrap())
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
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn record_interrupted(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<hv_contracts::ports::inference::CapacityClass>,
        ) -> UsageFact {
            UsageFact::WithoutAmount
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
        assert_eq!(detail.as_str(), UNREAD_DETAIL);
        assert_eq!(
            run_budget, None,
            "OBSERVED figures on a refusal whose ledger could not be read; EXPECTED none: \
             zeros would say nothing was spent"
        );
    }

    /// A sentence no refusal may carry: it stands for the text of the usage
    /// store's own error (a path, a statement, a driver's words).
    const PLANTED_STORE_SENTENCE: &str = "PLANTED-STORE-SENTENCE-7f3a";

    /// A usage sink whose ledger read fails with a sentence of the store's.
    #[derive(Debug)]
    struct FailingLedger;

    impl PersonalUsageSink for FailingLedger {
        fn record(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _outcome: &hv_contracts::ports::inference::InferenceOutcome,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn record_interrupted(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<hv_contracts::ports::inference::CapacityClass>,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn commission_ledger(&self, _scope: &str, _commission: &str) -> Result<RunLedger, String> {
            Err(PLANTED_STORE_SENTENCE.to_owned())
        }
    }

    /// VIBE-3368: when the run's spending cannot be read the refusal says so
    /// in one closed word of its own. It carries none of the store's text,
    /// and its word does not begin with the word for a call that would pass
    /// the budget, so a reader that matches that word's beginning does not
    /// take "could not read" for "over budget".
    #[test]
    fn a_ledger_read_failure_answers_its_own_closed_word_and_none_of_the_stores_text() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(FailingLedger)));
        let refusal = gate
            .admit("local", "commission", &budget(100), 10)
            .expect_err("a ledger that cannot be read admits nothing");
        let wire = serde_json::to_string(&refusal).expect("the refusal encodes");
        assert!(
            !wire.contains(PLANTED_STORE_SENTENCE),
            "OBSERVED the usage store's text in the refusal on the wire; EXPECTED none of it: \
             a refusal holds closed words"
        );
        let InferenceError::Capacity {
            cause,
            scope,
            retry_after_ms,
            detail,
            run_budget,
        } = refusal
        else {
            panic!("OBSERVED another error; EXPECTED a capacity refusal");
        };
        assert_eq!(
            detail.as_str(),
            "commission_budget_unread",
            "OBSERVED another detail for a ledger that could not be read; EXPECTED the closed \
             word commission_budget_unread and nothing after it"
        );
        assert!(
            !detail.as_str().starts_with(REFUSED_DETAIL),
            "OBSERVED a detail that begins with the over-budget word; EXPECTED a word of its own"
        );
        assert_eq!(cause, CapacityCause::CommissionBudget);
        assert_eq!(scope, CapacityScope::Person);
        assert_eq!(retry_after_ms, None);
        assert_eq!(
            run_budget, None,
            "OBSERVED figures on a refusal whose ledger could not be read; EXPECTED none"
        );
    }

    /// A usage sink with two ledgers, one per key, that says which was asked.
    #[derive(Debug)]
    struct TwoLedgers {
        commission: RunLedger,
        session: RunLedger,
        asked: Mutex<Vec<String>>,
    }

    impl TwoLedgers {
        fn new(commission: RunLedger, session: RunLedger) -> Self {
            Self {
                commission,
                session,
                asked: Mutex::new(Vec::new()),
            }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl PersonalUsageSink for TwoLedgers {
        fn record(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _outcome: &hv_contracts::ports::inference::InferenceOutcome,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn record_interrupted(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<hv_contracts::ports::inference::CapacityClass>,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn commission_ledger(&self, scope: &str, commission: &str) -> Result<RunLedger, String> {
            self.asked
                .lock()
                .unwrap()
                .push(format!("commission {scope} {commission}"));
            Ok(self.commission)
        }

        fn session_ledger(&self, scope: &str, session: &str) -> Result<RunLedger, String> {
            self.asked
                .lock()
                .unwrap()
                .push(format!("session {scope} {session}"));
            Ok(self.session)
        }
    }

    /// A native session id's 128 bits in the form the fact writer stores.
    const SESSION_TEXT: &str = "0190a7c4-5e21-0f3b-9c6d-2a4b8e1f7d53";

    fn session_key() -> BudgetKey {
        BudgetKey::Session(SESSION_TEXT.to_owned())
    }

    /// VIBE-3289: a budgeted call that names no commission is counted
    /// against its session. The gate asks the session's ledger with the
    /// stored form of the id, never the commission's, and refuses the call
    /// that would pass the ceiling with the session's figures.
    #[test]
    fn a_session_key_is_counted_against_the_sessions_ledger() {
        let sink = Arc::new(TwoLedgers::new(
            RunLedger::default(),
            RunLedger {
                estimated_micros: 90,
                counted_calls: 3,
                facts: 3,
                ..RunLedger::default()
            },
        ));
        let gate = Arc::new(RunBudgetGate::new(sink.clone()));
        let refusal = gate
            .admit_keyed(
                "local",
                &session_key(),
                &budget(100),
                11,
                PoolBilling::ApiKeyCanServe,
            )
            .expect_err("90 estimated and 11 to reserve pass a ceiling of 100");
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
        assert_eq!(detail.as_str(), "commission_budget_refused");
        let state = run_budget.expect("the refusal at the ceiling carries the session's figures");
        assert_eq!(
            (
                state.estimated_micro_usd,
                state.priced_calls,
                state.reserved_micro_usd
            ),
            (MicroDollars(90), 3, MicroDollars(0)),
            "OBSERVED other figures on a session's refusal; EXPECTED the session's ledger: 90 \
             estimated over three calls, nothing held"
        );
        let hold = gate
            .admit_keyed(
                "local",
                &session_key(),
                &budget(100),
                10,
                PoolBilling::ApiKeyCanServe,
            )
            .expect("90 estimated and 10 to reserve fit a ceiling of 100");
        assert_eq!(gate.open_reserved_of(&session_key()), 10);
        drop(hold);
        assert_eq!(
            sink.asked(),
            vec![
                format!("session local {SESSION_TEXT}"),
                format!("session local {SESSION_TEXT}")
            ],
            "OBSERVED other ledger reads; EXPECTED the session's ledger asked twice with the \
             stored form of the id and the commission's never"
        );
    }

    /// A session's ledger that cannot be read refuses the call with the
    /// unread word and no figures, as a commission's does (VIBE-3368).
    #[test]
    fn a_session_ledger_that_cannot_be_read_refuses_with_the_unread_word() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(NoLedger)));
        let refusal = gate
            .admit_keyed(
                "local",
                &session_key(),
                &budget(100),
                10,
                PoolBilling::SubscriptionOnly,
            )
            .expect_err("no ledger, no admission");
        let InferenceError::Capacity {
            detail, run_budget, ..
        } = refusal
        else {
            panic!("OBSERVED another error; EXPECTED a capacity refusal");
        };
        assert_eq!(detail.as_str(), "commission_budget_unread");
        assert_eq!(run_budget, None);
    }

    /// The two keys hold apart: a session whose stored text equals a
    /// commission's id shares no reservation with it. (A pin: the maps are
    /// keyed by the two-armed key from the first commit of this change.)
    #[test]
    fn a_session_and_a_commission_with_the_same_text_hold_apart() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(TwoLedgers::new(
            RunLedger::default(),
            RunLedger::default(),
        ))));
        let session = BudgetKey::Session("same-text".to_owned());
        let _by_commission = gate
            .admit("local", "same-text", &budget(100), 60)
            .expect("60 fits the commission's ceiling of 100");
        let _by_session = gate
            .admit_keyed(
                "local",
                &session,
                &budget(100),
                60,
                PoolBilling::SubscriptionOnly,
            )
            .expect("60 fits the session's ceiling of 100: the commission's 60 is another key's");
        assert_eq!(gate.open_reserved("same-text"), 60);
        assert_eq!(gate.open_reserved_of(&session), 60);
    }

    /// A session's call that was sent where an API key can serve and then
    /// dropped keeps its reservation under the session, and the session's
    /// next call counts it. (A pin of the kept path under the session key.)
    #[test]
    fn a_kept_reservation_of_a_session_counts_against_its_next_call() {
        let gate = Arc::new(RunBudgetGate::new(Arc::new(TwoLedgers::new(
            RunLedger::default(),
            RunLedger::default(),
        ))));
        let mut hold = gate
            .admit_keyed(
                "local",
                &session_key(),
                &budget(100),
                60,
                PoolBilling::ApiKeyCanServe,
            )
            .expect("60 fits a ceiling of 100");
        hold.dispatching(PoolBilling::ApiKeyCanServe);
        drop(hold);
        assert_eq!(gate.kept_reserved_of(&session_key()), 60);
        assert_eq!(gate.open_reserved_of(&session_key()), 0);
        let refusal = gate.admit_keyed(
            "local",
            &session_key(),
            &budget(100),
            50,
            PoolBilling::ApiKeyCanServe,
        );
        assert!(
            refusal.is_err(),
            "OBSERVED a session's call of 50 admitted over a kept 60 under a ceiling of 100; \
             EXPECTED it refused"
        );
    }

    /// VIBE-3433: the reservation prices the output limit the request
    /// carries. Under the earlier rule every call was reserved at 8,192
    /// output tokens, so a call with a larger limit could cost more than was
    /// reserved for it and pass the ceiling with one long answer.
    #[test]
    fn the_reservation_prices_the_output_limit_the_request_carries() {
        let five_minutes = crate::pricing::RequestedCacheTtl::FiveMinute;
        let reserve =
            |limit: u64| reservation_micros("claude-haiku-5-5", false, five_minutes, 400, limit);
        // Haiku 5.5 writes output at 0.5 dollars a million tokens: 32,768
        // tokens are 16,384 micro-dollars and 8,192 tokens are 4,096.
        assert!(
            reserve(32_768) >= 16_384,
            "OBSERVED a reservation of {} micro-dollars for a limit of 32,768 output tokens on \
             claude-haiku-5-5; EXPECTED at least their list price, 16,384",
            reserve(32_768)
        );
        assert!(
            (4_096..16_384).contains(&reserve(8_192)),
            "OBSERVED a reservation of {} micro-dollars for a limit of 8,192 output tokens; \
             EXPECTED their list price, 4,096, and the prompt's small part, under 16,384",
            reserve(8_192)
        );
        assert!(
            reserve(128_000) > reserve(32_768),
            "OBSERVED the same reservation for limits of 128,000 and 32,768 output tokens; \
             EXPECTED the larger limit to reserve more"
        );
        assert_eq!(
            reservation_micros(
                "a-model-with-no-price-row",
                false,
                five_minutes,
                400,
                32_768
            ),
            0,
            "OBSERVED a reservation for a model with no price; EXPECTED 0, which the gate \
             treats as a call it cannot count"
        );
    }

    /// THR-FR-17, m1 (the cache marks' money condition): a run's call is held,
    /// before it is sent, with its whole prompt at the model's cache-WRITE
    /// rate, the most a marked prompt can cost. So a run whose remaining
    /// ceiling covers the call at the plain input price, and not the write
    /// premium, is refused before the call; the same call under a ceiling
    /// that covers the premium is admitted (the control: the refusal is the
    /// premium's, not the gate's habit).
    ///
    /// A pin, not red first: the reservation priced the prompt at the write
    /// rate before the route wrote any mark. The plant C1 of
    /// `crates/throttle/tests/cache-marks-sabotage.sh` prices the prompt at
    /// the plain input rate and this test goes red on it.
    // req: THR-FR-17
    #[test]
    fn a_run_whose_ceiling_covers_plain_input_but_not_the_write_premium_is_refused_before_the_call()
    {
        const MODEL: &str = "claude-sonnet-4-6";
        const BODY_BYTES: u64 = 4_000_000;
        let rates = crate::pricing::strict_api_price_rates_at(MODEL, false)
            .expect("the model has a price row");
        let prompt_tokens = crate::pricing::reservation_prompt_tokens(BODY_BYTES);
        // A rate is micro-dollars for a million tokens.
        let at_input = prompt_tokens * rates.input / 1_000_000;
        let at_write = prompt_tokens * rates.cache_creation / 1_000_000;
        assert!(
            at_write > at_input,
            "the fixture needs a write rate above the input rate: {at_write} against {at_input}"
        );
        // No output limit: the reservation is the prompt's alone.
        let reserve = reservation_micros(
            MODEL,
            false,
            crate::pricing::RequestedCacheTtl::FiveMinute,
            BODY_BYTES,
            0,
        );
        assert_eq!(
            reserve, at_write,
            "OBSERVED a reservation of {reserve} micro-dollars for a prompt of {prompt_tokens} \
             tokens; EXPECTED the prompt at the cache-write rate, {at_write} (at the plain input \
             rate it is {at_input})"
        );
        let gate = || {
            Arc::new(RunBudgetGate::new(Arc::new(TwoLedgers::new(
                RunLedger::default(),
                RunLedger::default(),
            ))))
        };
        let between = (at_input + at_write) / 2;
        let refused = gate().admit_keyed(
            "local",
            &session_key(),
            &budget(between),
            reserve,
            PoolBilling::ApiKeyCanServe,
        );
        assert!(
            refused.is_err(),
            "OBSERVED the call admitted under a ceiling of {between} micro-dollars, which covers \
             its prompt at the input rate ({at_input}) and not at the write rate ({at_write}); \
             EXPECTED it refused before the call"
        );
        let admitted = gate().admit_keyed(
            "local",
            &session_key(),
            &budget(at_write),
            reserve,
            PoolBilling::ApiKeyCanServe,
        );
        assert!(
            admitted.is_ok(),
            "OBSERVED the call refused under a ceiling of {at_write} micro-dollars, which covers \
             its prompt at the write rate; EXPECTED it admitted"
        );
    }

    /// The claim rows of a home, for VIBE-3660a's tests: the served calls of
    /// any commission whose outcome is not recorded, or an unreadable store.
    #[derive(Debug, Default)]
    struct Claims {
        ids: Mutex<Vec<String>>,
        unreadable: bool,
    }

    impl Claims {
        fn set(&self, ids: &[&str]) {
            *self.ids.lock().unwrap() = ids.iter().map(|id| (*id).to_owned()).collect();
        }
    }

    impl ClaimRows for Claims {
        fn unsettled_served(
            &self,
            _scope: &str,
            _commission_id: &str,
        ) -> Result<Vec<String>, String> {
            if self.unreadable {
                return Err("the claim store could not be read".to_owned());
            }
            Ok(self.ids.lock().unwrap().clone())
        }

        fn unsettled_served_under(
            &self,
            _scope: &str,
            _commission_prefix: &str,
            _limit: u32,
        ) -> Result<Vec<(String, String)>, String> {
            Err("the run budget reads no prefix".to_owned())
        }
    }

    /// A usage reader with the one-snapshot read (VIBE-3660a): the ledger,
    /// and which asked ids have a fact. It records what it was asked.
    #[derive(Debug, Default)]
    struct FactsLedger {
        ledger: RunLedger,
        with_fact: Mutex<std::collections::BTreeSet<String>>,
        asked: Mutex<Vec<String>>,
    }

    impl PersonalUsageSink for FactsLedger {
        fn record(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _outcome: &hv_contracts::ports::inference::InferenceOutcome,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn record_interrupted(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<hv_contracts::ports::inference::CapacityClass>,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn commission_ledger(&self, _scope: &str, _commission: &str) -> Result<RunLedger, String> {
            self.asked.lock().unwrap().push("ledger".to_owned());
            Ok(self.ledger)
        }

        fn commission_ledger_with_facts(
            &self,
            _scope: &str,
            _commission: &str,
            request_ids: &[String],
        ) -> Result<(RunLedger, std::collections::BTreeSet<String>), String> {
            self.asked
                .lock()
                .unwrap()
                .push(format!("with_facts {}", request_ids.join(",")));
            let with_fact = self.with_fact.lock().unwrap();
            Ok((
                self.ledger,
                request_ids
                    .iter()
                    .filter(|id| with_fact.contains(*id))
                    .cloned()
                    .collect(),
            ))
        }
    }

    const CUT: &str = "00000000-0000-4000-8000-0000000000c1";
    const NEXT: &str = "00000000-0000-4000-8000-0000000000c2";
    const IN_FLIGHT: &str = "00000000-0000-4000-8000-0000000000c3";

    fn sealed(ceiling: u64) -> RunBudget {
        RunBudget {
            ceiling_micro_usd: MicroDollars(ceiling),
            unpriced: RunUnpriced::Refuse,
        }
    }

    fn gate_with(sink: Arc<FactsLedger>, claims: Arc<Claims>) -> Arc<RunBudgetGate> {
        Arc::new(RunBudgetGate::with_claims(sink, claims))
    }

    fn detail_of(refusal: &InferenceError) -> String {
        match refusal {
            InferenceError::Capacity {
                cause: CapacityCause::CommissionBudget,
                detail,
                ..
            } => detail.as_str().to_owned(),
            other => format!("not a commission budget refusal: {other:?}"),
        }
    }

    /// VIBE-3660a: after a restart (a fresh gate holds nothing), a served
    /// call of the commission with no outcome and no usage fact, a call cut
    /// by the stop, refuses the commission's next call by its own word,
    /// `commission_call_unsettled`: never the unpriced word, which would
    /// blame a missing price (rocket-review's condition). Before the repair
    /// such a call was counted nowhere and the next call was admitted.
    #[test]
    fn a_call_cut_by_a_stop_refuses_the_commissions_next_call_after_a_restart() {
        let claims = Arc::new(Claims::default());
        claims.set(&[CUT]);
        let gate = gate_with(Arc::new(FactsLedger::default()), claims);
        let refusal = gate
            .admit_for_request(
                "local",
                "commission",
                NEXT,
                &sealed(100),
                10,
                PoolBilling::ApiKeyCanServe,
            )
            .map(|_| ())
            .expect_err("a call cut by a stop must refuse the next call");
        assert_eq!(detail_of(&refusal), CALL_UNSETTLED_DETAIL);
        assert_ne!(detail_of(&refusal), UNPRICED_DETAIL);
        // The stop road keeps its own word beside the no-amount road's, and
        // its refusal still carries the run's figures.
        assert_ne!(detail_of(&refusal), CALL_NO_AMOUNT_DETAIL);
        assert!(
            matches!(
                refusal,
                InferenceError::Capacity {
                    run_budget: Some(_),
                    ..
                }
            ),
            "OBSERVED the stop road's refusal with no figures; EXPECTED the run's state"
        );
    }

    /// VIBE-3660a: a call this daemon holds in flight has its claim row and
    /// no fact yet; it is the daemon's own and refuses nothing.
    #[test]
    fn a_call_in_flight_in_this_daemon_refuses_nothing() {
        let claims = Arc::new(Claims::default());
        let gate = gate_with(Arc::new(FactsLedger::default()), Arc::clone(&claims));
        let _in_flight = gate
            .admit_for_request(
                "local",
                "commission",
                IN_FLIGHT,
                &sealed(100),
                10,
                PoolBilling::ApiKeyCanServe,
            )
            .expect("the first call");
        claims.set(&[IN_FLIGHT]);
        gate.admit_for_request(
            "local",
            "commission",
            NEXT,
            &sealed(100),
            10,
            PoolBilling::ApiKeyCanServe,
        )
        .expect("a concurrent call beside the daemon's own in-flight call");
    }

    /// VIBE-3660a, rocket-review's condition: the ledger and the fact check
    /// are ONE read (one snapshot), asked with the claim ids read before it;
    /// a cut call whose fact was written is counted in the ledger, not as
    /// unsettled. The gate never reads the plain ledger beside it.
    #[test]
    fn a_cut_call_with_its_fact_is_counted_once_in_one_snapshot() {
        let claims = Arc::new(Claims::default());
        claims.set(&[CUT]);
        let sink = Arc::new(FactsLedger {
            ledger: RunLedger {
                settled_micros: 40,
                counted_calls: 1,
                facts: 1,
                ..RunLedger::default()
            },
            ..FactsLedger::default()
        });
        sink.with_fact.lock().unwrap().insert(CUT.to_owned());
        let gate = gate_with(Arc::clone(&sink), claims);
        gate.admit_for_request(
            "local",
            "commission",
            NEXT,
            &sealed(100),
            10,
            PoolBilling::ApiKeyCanServe,
        )
        .expect("a cut call with its fact is in the ledger, not unsettled");
        assert_eq!(
            *sink.asked.lock().unwrap(),
            vec![format!("with_facts {CUT}")],
            "OBSERVED the reads the gate asked; EXPECTED one snapshot read with the claim ids"
        );
    }

    /// VIBE-3660a, D1 by id: a leftover cut call is not cancelled by an
    /// unrelated call this daemon holds in flight whose row the claim read
    /// did not hold. Subtracting a COUNT of open calls would cancel it.
    #[test]
    fn a_leftover_is_not_cancelled_by_an_unrelated_call_in_flight() {
        let claims = Arc::new(Claims::default());
        let gate = gate_with(Arc::new(FactsLedger::default()), Arc::clone(&claims));
        let _in_flight = gate
            .admit_for_request(
                "local",
                "commission",
                IN_FLIGHT,
                &sealed(100),
                10,
                PoolBilling::ApiKeyCanServe,
            )
            .expect("the call in flight");
        claims.set(&[CUT]);
        let refusal = gate
            .admit_for_request(
                "local",
                "commission",
                NEXT,
                &sealed(100),
                10,
                PoolBilling::ApiKeyCanServe,
            )
            .map(|_| ())
            .expect_err("the leftover must still refuse");
        assert_eq!(detail_of(&refusal), CALL_UNSETTLED_DETAIL);
    }

    /// VIBE-3660a: an API-key call dropped after dispatch with no fact keeps
    /// its reservation (VIBE-3167), which counts it; its row is not also
    /// counted as unsettled.
    #[test]
    fn a_kept_call_is_not_counted_twice() {
        let claims = Arc::new(Claims::default());
        let gate = gate_with(Arc::new(FactsLedger::default()), Arc::clone(&claims));
        let mut kept = gate
            .admit_for_request(
                "local",
                "commission",
                CUT,
                &sealed(100),
                30,
                PoolBilling::ApiKeyCanServe,
            )
            .expect("the call");
        kept.dispatching(PoolBilling::ApiKeyCanServe);
        drop(kept);
        assert_eq!(gate.kept_reserved("commission"), 30);
        claims.set(&[CUT]);
        gate.admit_for_request(
            "local",
            "commission",
            NEXT,
            &sealed(100),
            10,
            PoolBilling::ApiKeyCanServe,
        )
        .expect("a kept call counts once, by its kept reservation");
    }

    /// VIBE-3660a: claim rows that cannot be read refuse the call as
    /// unread spending: fail closed.
    #[test]
    fn unreadable_claim_rows_refuse_the_call() {
        let claims = Arc::new(Claims {
            unreadable: true,
            ..Claims::default()
        });
        let gate = gate_with(Arc::new(FactsLedger::default()), claims);
        let refusal = gate
            .admit_for_request(
                "local",
                "commission",
                NEXT,
                &sealed(100),
                10,
                PoolBilling::ApiKeyCanServe,
            )
            .map(|_| ())
            .expect_err("unreadable claims must refuse");
        assert_eq!(detail_of(&refusal), UNREAD_DETAIL);
    }

    /// VIBE-3660a: a usage reader with no one-snapshot read, beside claim
    /// rows, refuses the call as unread spending: the gate never falls back
    /// to two reads.
    #[test]
    fn a_reader_without_the_one_snapshot_read_refuses_the_call() {
        let gate = Arc::new(RunBudgetGate::with_claims(
            Arc::new(Ledger {
                row: RunLedger::default(),
            }),
            Arc::new(Claims::default()),
        ));
        let refusal = gate
            .admit_for_request(
                "local",
                "commission",
                NEXT,
                &sealed(100),
                10,
                PoolBilling::ApiKeyCanServe,
            )
            .map(|_| ())
            .expect_err("no one-snapshot read must refuse");
        assert_eq!(detail_of(&refusal), UNREAD_DETAIL);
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

    /// VIBE-3851 (the coordinator's red): a hand-written configuration whose
    /// account has provider `anthropic` and holds an API key bills per call.
    /// The call's context, built as the route builds it from the
    /// configuration, reads as one an API key can serve, and a model with no
    /// price is refused under a ceiling before anything is sent.
    #[test]
    fn a_hand_written_anthropic_account_with_an_api_key_refuses_an_unpriced_call() {
        use super::super::per_call_account_tests::{account, config_with, key};
        let config = config_with(vec![account(
            "main",
            "max",
            crate::provider::Provider::Anthropic,
            key("planted-hand-written-key-0001"),
        )]);
        let routed = context(None, false)
            .with_api_key_accounts(super::super::api_key_account_names(&config));
        assert_eq!(
            PoolBilling::of(&routed),
            PoolBilling::ApiKeyCanServe,
            "OBSERVED the billing of a pool whose one account holds an API key under provider \
             anthropic; EXPECTED billed per call"
        );
        let gate = Arc::new(RunBudgetGate::new(Arc::new(Ledger {
            row: RunLedger::default(),
        })));
        let allow = budget(100);
        let Err(refusal) =
            gate.admit_for("local", "commission", &allow, 0, PoolBilling::of(&routed))
        else {
            panic!(
                "OBSERVED a model with no price admitted under a ceiling on a hand-written \
                 account that holds an API key; EXPECTED it refused before anything is sent"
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
        let row = RunLedger {
            settled_micros: 40,
            estimated_micros: 3,
            unpriced_calls: 2,
            unchecked_calls: 1,
            counted_calls: 4,
            api_key_unpriced_calls: 2,
            facts: 7,
        };
        // VIBE-3651 changed this fixture by name: a call is no longer
        // admitted beside an API-key call with no amount that no hold counts,
        // so the kept call is admitted before the ledger shows the two facts.
        let ledger = Arc::new(SwitchLedger::default());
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
            .expect("50 fits on an empty ledger");
        kept.dispatching(PoolBilling::ApiKeyCanServe);
        kept.keep(KeptCall::FactWithoutAmount);
        ledger.set(row);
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
        let restarted = open_gate(row);
        let after = figures(&restarted);
        assert_eq!(
            (after.reserved_micro_usd, after.unpriced_unheld_calls),
            (MicroDollars(0), 2),
            "OBSERVED (reserved, not held) after a restart; EXPECTED nothing reserved and both \
             API-key calls with no amount said to be not held"
        );
    }

    /// VIBE-3651: an API-key call that ended with no amount, whose
    /// reservation no hold of this daemon counts (the daemon restarted), is
    /// never read as zero: the commission's next call is refused, on any
    /// pool, and the figures say the call is not held. Before, the ledger
    /// summed it as nothing and the call was admitted.
    ///
    /// The word is `commission_call_no_amount`, this road's own: a cost of
    /// this run is unknown, as for a call cut by a stop, and a reader tells
    /// the two roads apart by the word. It was the unpriced word, which now
    /// means one thing only, a call whose own model has no price.
    #[test]
    fn an_api_key_call_with_no_amount_that_no_hold_counts_refuses_the_next_call() {
        let row = RunLedger {
            unpriced_calls: 1,
            api_key_unpriced_calls: 1,
            facts: 1,
            ..RunLedger::default()
        };
        for pool in [PoolBilling::ApiKeyCanServe, PoolBilling::SubscriptionOnly] {
            let restarted = open_gate(row);
            let refusal = restarted
                .admit_for("local", "commission", &budget(100), 10, pool)
                .expect_err(
                    "a call with no amount that no hold counts is never read as zero: refused",
                );
            assert_eq!(
                refused_detail(&refusal),
                CALL_NO_AMOUNT_DETAIL,
                "OBSERVED the refusal's word on {pool:?} for an earlier call with no amount \
                 that nothing counts; EXPECTED that road's own word, not the word of a model \
                 with no price and not the stop road's"
            );
            let InferenceError::Capacity { run_budget, .. } = refusal else {
                unreachable!()
            };
            assert_eq!(
                run_budget.expect("the figures").unpriced_unheld_calls,
                1,
                "OBSERVED the figures on {pool:?}; EXPECTED the one call said to be not held"
            );
        }
    }

    /// Each word has one meaning. A call whose own model has no price, in a
    /// run that also has an earlier call with no amount that nothing counts,
    /// is refused for the earlier call: the run starts no further call
    /// whatever the next one is. The same call in a run with no such earlier
    /// call keeps the unpriced word.
    #[test]
    fn the_five_refusal_words_are_five_and_as_the_contract_admitted_them() {
        let words = [
            REFUSED_DETAIL,
            UNREAD_DETAIL,
            UNPRICED_DETAIL,
            CALL_UNSETTLED_DETAIL,
            CALL_NO_AMOUNT_DETAIL,
        ];
        assert_eq!(
            words,
            [
                "commission_budget_refused",
                "commission_budget_unread",
                "commission_budget_unpriced",
                "commission_call_unsettled",
                "commission_call_no_amount",
            ],
            "the words on the wire, each with one meaning"
        );
        let distinct: std::collections::BTreeSet<&str> = words.into_iter().collect();
        assert_eq!(distinct.len(), 5);
    }

    #[test]
    fn a_call_with_no_price_beside_an_earlier_unknown_cost_answers_the_runs_word() {
        let unknown = RunLedger {
            unpriced_calls: 1,
            api_key_unpriced_calls: 1,
            facts: 1,
            ..RunLedger::default()
        };
        let words: Vec<String> = [unknown, RunLedger::default()]
            .into_iter()
            .map(|row| {
                let refusal = open_gate(row)
                    .admit_for(
                        "local",
                        "commission",
                        &budget(100),
                        0,
                        PoolBilling::ApiKeyCanServe,
                    )
                    .expect_err("a call with no price is refused where an API key can serve");
                refused_detail(&refusal).to_owned()
            })
            .collect();
        assert_eq!(
            words,
            [CALL_NO_AMOUNT_DETAIL, UNPRICED_DETAIL],
            "OBSERVED the words of a call with no price, beside an earlier call of unknown \
             cost and alone; EXPECTED the earlier call's word first and the model's word alone"
        );
    }

    /// VIBE-3651's guard does not refuse a call whose own hold still counts:
    /// a fact written with no amount while its call's reservation is open
    /// (the body has not ended), or after the reservation was kept, is held.
    #[test]
    fn a_call_with_no_amount_whose_hold_still_counts_refuses_nothing() {
        let ledger = Arc::new(SwitchLedger::default());
        let gate = Arc::new(RunBudgetGate::new(ledger.clone()));
        let mut first = gate
            .admit_for(
                "local",
                "commission",
                &budget(100),
                30,
                PoolBilling::ApiKeyCanServe,
            )
            .expect("the first call fits");
        first.dispatching(PoolBilling::ApiKeyCanServe);
        ledger.set(RunLedger {
            unpriced_calls: 1,
            api_key_unpriced_calls: 1,
            facts: 1,
            ..RunLedger::default()
        });
        let second = gate
            .admit_for(
                "local",
                "commission",
                &budget(100),
                30,
                PoolBilling::ApiKeyCanServe,
            )
            .expect("the first call's fact is written while its hold is open: held, not unheld");
        first.keep(KeptCall::FactWithoutAmount);
        let third = gate
            .admit_for(
                "local",
                "commission",
                &budget(100),
                30,
                PoolBilling::ApiKeyCanServe,
            )
            .expect("the first call's reservation is kept: held, not unheld");
        drop((second, third));
    }

    /// THR-FR-17 (the coordinator's r4, rocket-review's m2c), both
    /// directions on the gate. A run with a ceiling of 100 makes two marked
    /// calls on an API-key pool, each held for 60. When the first call's fact
    /// carries its amount (20), the ledger counts it and the hold is
    /// released: the second call is served, not refused for a missing
    /// amount. When the first call's fact carries no amount, its hold of 60
    /// stays against the ceiling: the second call does not fit and is
    /// refused by the ceiling; the first is never read as zero spend and its
    /// reservation is never given back as unspent.
    // req: THR-FR-17
    #[test]
    fn a_runs_second_marked_call_is_served_after_a_fact_with_its_amount_and_held_out_after_one_without(
    ) {
        let admit = |gate: &Arc<RunBudgetGate>| {
            gate.admit_for(
                "local",
                "commission",
                &budget(100),
                60,
                PoolBilling::ApiKeyCanServe,
            )
        };
        // With its amount.
        let ledger = Arc::new(SwitchLedger::default());
        let gate = Arc::new(RunBudgetGate::new(ledger.clone()));
        let mut first = admit(&gate).expect("the first marked call fits");
        first.dispatching(PoolBilling::ApiKeyCanServe);
        ledger.set(RunLedger {
            settled_micros: 20,
            facts: 1,
            ..RunLedger::default()
        });
        first.settle(settlement(Some(UsageFact::WithAmount), true));
        let second = admit(&gate).expect(
            "OBSERVED the second marked call refused; EXPECTED it served: 20 spent and 60 held \
             fit a ceiling of 100",
        );
        drop(second);

        // With no amount.
        let ledger = Arc::new(SwitchLedger::default());
        let gate = Arc::new(RunBudgetGate::new(ledger.clone()));
        let mut first = admit(&gate).expect("the first marked call fits");
        first.dispatching(PoolBilling::ApiKeyCanServe);
        ledger.set(RunLedger {
            unpriced_calls: 1,
            api_key_unpriced_calls: 1,
            facts: 1,
            ..RunLedger::default()
        });
        first.settle(settlement(Some(UsageFact::WithoutAmount), true));
        let refusal = admit(&gate).expect_err(
            "OBSERVED the second call admitted; EXPECTED it held out: the first call's 60 stays \
             against the ceiling of 100",
        );
        assert!(
            matches!(
                refusal,
                InferenceError::Capacity {
                    cause: CapacityCause::CommissionBudget,
                    ..
                }
            ),
            "OBSERVED {refusal:?}; EXPECTED the ceiling's own refusal"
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

    /// An organization: a team identity's scope.
    const TEAM: &str = "22222222-2222-4222-8222-222222222222";

    fn open_gate(row: RunLedger) -> Arc<RunBudgetGate> {
        Arc::new(RunBudgetGate::new(Arc::new(Ledger { row })))
    }

    /// (open, kept, kept calls with a fact) of the commission.
    fn held(gate: &RunBudgetGate) -> (u64, u64, u64) {
        (
            gate.open_reserved("commission"),
            gate.kept_reserved("commission"),
            gate.kept_fact_calls("commission"),
        )
    }

    fn figures(gate: &Arc<RunBudgetGate>, scope: &str, pool: PoolBilling) -> RunBudgetState {
        let refusal = gate
            .admit_for(scope, "commission", &budget(100), 101, pool)
            .expect_err("101 never fits a ceiling of 100");
        let InferenceError::Capacity { run_budget, .. } = refusal else {
            panic!("OBSERVED another error; EXPECTED a capacity refusal");
        };
        run_budget.expect("the figures")
    }

    fn context(organization: Option<&str>, api_key: bool) -> NativeRouteContext {
        let identity = super::super::NativeIdentity {
            operation_id: "018f6b1e-7c3a-7d4e-9f00-0123456789ab".to_owned(),
            request_id: "0b9d1c2e-5a6f-4c3d-9e8f-001122334455".to_owned(),
            request_class: "main".to_owned(),
            principal: "local:1000".to_owned(),
            organization: organization.map(str::to_owned),
            attribution: hv_contracts::ports::inference::Attribution::default(),
            payload_digest: super::super::payload_digest(b"{}"),
            catalog_revision: String::new(),
        };
        let context = NativeRouteContext::new(
            super::super::ControlsReceipt::default(),
            std::collections::HashMap::new(),
            None,
            identity,
        );
        if api_key {
            context.with_api_key_accounts(std::collections::HashSet::from(["main".to_owned()]))
        } else {
            context
        }
    }

    /// rocket-review F1 on VIBE-3167. For a team identity the personal sink
    /// answers "not this writer's call": the team path writes the fact and
    /// the team budget settles the call. This gate keeps nothing for it,
    /// even where an API key served it, and counts no fact of its own.
    #[test]
    fn a_team_call_keeps_no_reservation_and_counts_no_fact() {
        assert_eq!(
            settlement(Some(UsageFact::NotThisWriter), true),
            Settlement::Release,
            "OBSERVED the settlement of a call that is not this writer's, served on an API key; \
             EXPECTED its reservation released"
        );
        let gate = open_gate(RunLedger::default());
        let mut hold = gate
            .admit_for(
                TEAM,
                "commission",
                &budget(100),
                30,
                PoolBilling::TeamSettled,
            )
            .unwrap();
        hold.dispatching(PoolBilling::TeamSettled);
        hold.settle(settlement(Some(UsageFact::NotThisWriter), true));
        assert_eq!(
            held(&gate),
            (0, 0, 0),
            "OBSERVED (open, kept, kept calls with a fact) after a budgeted team call ended; \
             EXPECTED nothing held and no fact counted: the team budget settles it"
        );
    }

    /// rocket-review F1, the second case. A fact the store refused does not
    /// exist: the reservation is kept, as for any call with no fact, and it
    /// is not counted among the kept calls that have one.
    #[test]
    fn a_fact_the_store_refused_is_kept_as_a_call_with_no_fact() {
        assert_eq!(
            settlement(Some(UsageFact::NotWritten), true),
            Settlement::Keep(KeptCall::NoFact),
            "OBSERVED the settlement of a call whose fact the store refused; EXPECTED its \
             reservation kept as a call with no fact"
        );
        let gate = open_gate(RunLedger::default());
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
        hold.settle(settlement(Some(UsageFact::NotWritten), true));
        assert_eq!(
            held(&gate),
            (0, 30, 0),
            "OBSERVED (open, kept, kept calls with a fact) after the store refused the fact; \
             EXPECTED 30 kept and no fact counted"
        );
    }

    /// A dispatched call on an API-key pool, admitted for 30 of a ceiling of
    /// 100, whose response body never yields and whose stream has a usage
    /// sink (VIBE-3219): the wrapped response, the call's context and the
    /// gate. The context holds the serving attempt's record, a 2xx body on
    /// the API-key account.
    fn cut_response(expects_fact: bool) -> (Response, Arc<NativeRouteContext>, Arc<RunBudgetGate>) {
        let gate = open_gate(RunLedger::default());
        let context = Arc::new(context(None, true));
        context.observe(
            &crate::state::RequestLog {
                account: "main".to_owned(),
                status: 200,
                ..Default::default()
            },
            (None, None),
        );
        if expects_fact {
            context.expect_usage_fact();
        }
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
        let never =
            futures_util::stream::pending::<Result<axum::body::Bytes, std::convert::Infallible>>();
        let response = settle_when_body_ends(
            Response::new(Body::from_stream(never)),
            hold,
            context.clone(),
        );
        (response, context, gate)
    }

    /// VIBE-3219, and section 3 of VIBE-3447: a cut stream keeps its hold
    /// until the call's fact is known. The caller hangs up mid-stream; the
    /// interrupted fact is written a moment later, off the stream. Until it
    /// is noted the reservation stays open; then it is kept as a call whose
    /// fact carries no amount, so the state counts one fact and one kept
    /// reservation for it, never a call "with no fact" beside a fact that
    /// exists.
    #[tokio::test]
    async fn a_call_its_caller_cut_is_settled_by_the_fact_noted_after_the_cut() {
        let (response, context, gate) = cut_response(true);
        // The caller hangs up before the body ends.
        drop(response);
        assert_eq!(
            held(&gate),
            (30, 0, 0),
            "OBSERVED (open, kept, kept calls with a fact) at the moment the caller hung up, \
             before the call's fact is known; EXPECTED the reservation still open"
        );
        // The interrupted fact arrives: written, and it carries no amount.
        context.note_usage_fact(UsageFact::WithoutAmount);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while held(&gate) != (0, 30, 1) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            held(&gate),
            (0, 30, 1),
            "OBSERVED (open, kept, kept calls with a fact) after the cut call's fact was noted; \
             EXPECTED its 30 kept as a call whose fact carries no amount"
        );
    }

    /// The same cut where no fact ever arrives (the write was lost): after
    /// the bounded wait the reservation is kept as a call with no fact, the
    /// rule a dropped hold always had. A pin: it holds before VIBE-3219 too.
    #[tokio::test(start_paused = true)]
    async fn a_cut_call_whose_fact_never_arrives_is_kept_as_a_call_with_no_fact() {
        let (response, _context, gate) = cut_response(true);
        drop(response);
        // Longer than any wait for the fact; the paused clock moves by itself.
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        assert_eq!(
            held(&gate),
            (0, 30, 0),
            "OBSERVED (open, kept, kept calls with a fact) long after a cut whose fact never \
             arrived; EXPECTED its 30 kept as a call with no fact"
        );
    }

    /// A cut call whose stream has no usage sink has no fact to wait for:
    /// its reservation is kept at once, as before. A pin: it holds before
    /// VIBE-3219 too.
    #[tokio::test]
    async fn a_cut_call_with_no_usage_sink_is_kept_at_once() {
        let (response, _context, gate) = cut_response(false);
        drop(response);
        assert_eq!(
            held(&gate),
            (0, 30, 0),
            "OBSERVED (open, kept, kept calls with a fact) at once after a cut on a stream with \
             no usage sink; EXPECTED its 30 kept as a call with no fact"
        );
    }

    /// Every answer of the sink with both capacities: nothing is left to a
    /// catch-all arm.
    #[test]
    fn the_settlement_of_every_answer_is_stated() {
        use KeptCall::{FactWithoutAmount, NoFact};
        use Settlement::{Keep, Release};
        use UsageFact::{NotThisWriter, NotWritten, WithAmount, WithoutAmount};
        for (fact, on_api_key, expected) in [
            (Some(WithAmount), true, Release),
            (Some(WithAmount), false, Release),
            (Some(WithoutAmount), true, Keep(FactWithoutAmount)),
            (Some(WithoutAmount), false, Release),
            (Some(NotWritten), true, Keep(NoFact)),
            (Some(NotWritten), false, Release),
            (Some(NotThisWriter), true, Release),
            (Some(NotThisWriter), false, Release),
            (None, true, Keep(NoFact)),
            (None, false, Release),
        ] {
            assert_eq!(
                settlement(fact, on_api_key),
                expected,
                "OBSERVED the settlement of {fact:?} with served-on-an-API-key {on_api_key}"
            );
        }
    }

    /// The route asks the pool's billing of the context. A team identity is
    /// team-settled whatever accounts the pool holds, so neither the drop
    /// path nor the no-price rule treats it as a person's own API key.
    #[test]
    fn a_team_identity_is_never_billed_as_an_api_key_pool() {
        for (organization, api_key, expected) in [
            (Some(TEAM), true, PoolBilling::TeamSettled),
            (Some(TEAM), false, PoolBilling::TeamSettled),
            (None, true, PoolBilling::ApiKeyCanServe),
            (None, false, PoolBilling::SubscriptionOnly),
        ] {
            assert_eq!(
                PoolBilling::of(&context(organization, api_key)),
                expected,
                "OBSERVED the billing of a call with organization {organization:?} on a pool \
                 where an API key can serve = {api_key}"
            );
        }
    }

    /// The interrupted-call writer leaves a personal fact for any identity,
    /// so a team's call can come back as "a fact with no amount". A hold that
    /// was admitted as team-settled is released whatever the sink answered.
    #[test]
    fn a_team_settled_hold_is_released_whatever_the_sink_answered() {
        for answer in [
            Some(UsageFact::WithoutAmount),
            Some(UsageFact::NotWritten),
            None,
        ] {
            let gate = open_gate(RunLedger::default());
            let mut hold = gate
                .admit_for(
                    TEAM,
                    "commission",
                    &budget(100),
                    30,
                    PoolBilling::TeamSettled,
                )
                .unwrap();
            hold.dispatching(PoolBilling::TeamSettled);
            hold.settle(settlement(answer, true));
            assert_eq!(
                held(&gate),
                (0, 0, 0),
                "OBSERVED (open, kept, kept calls with a fact) after a team-settled hold was \
                 settled with the answer {answer:?} on an API key; EXPECTED nothing held"
            );
        }
    }

    /// A team caller that hangs up after the call was sent leaves nothing
    /// kept, and a team call with no price follows the budget's own policy.
    #[test]
    fn a_team_call_dropped_after_dispatch_keeps_no_reservation() {
        let gate = open_gate(RunLedger::default());
        let mut hold = gate
            .admit_for(
                TEAM,
                "commission",
                &budget(100),
                30,
                PoolBilling::TeamSettled,
            )
            .unwrap();
        hold.dispatching(PoolBilling::TeamSettled);
        drop(hold);
        assert_eq!(
            held(&gate),
            (0, 0, 0),
            "OBSERVED (open, kept, kept calls with a fact) after a team caller hung up; \
             EXPECTED nothing held"
        );
        let unpriced = gate
            .admit_for(
                TEAM,
                "commission",
                &budget(100),
                0,
                PoolBilling::TeamSettled,
            )
            .expect("the allow policy admits a team call with no price");
        assert_eq!(unpriced.reserved_micros(), 0);
    }

    /// The condition on the team limit (rocket-review, the coordinator): the
    /// state never reads as if the ceiling had counted the call. A team call
    /// that an API key served is written by the team path on the
    /// subscription basis with no amount (member C's pin in
    /// `native_inference`), which the run ledger reads as unchecked. The
    /// state counts it among the calls whose cost is not known, never as
    /// zero cost, and shows nothing reserved for it.
    #[test]
    fn a_team_call_on_an_api_key_shows_as_a_call_whose_cost_is_not_known() {
        let gate = open_gate(RunLedger {
            unchecked_calls: 1,
            facts: 1,
            ..RunLedger::default()
        });
        let mut hold = gate
            .admit_for(
                TEAM,
                "commission",
                &budget(100),
                30,
                PoolBilling::TeamSettled,
            )
            .unwrap();
        hold.dispatching(PoolBilling::TeamSettled);
        hold.settle(settlement(Some(UsageFact::NotThisWriter), true));
        assert_eq!(
            figures(&gate, TEAM, PoolBilling::TeamSettled),
            RunBudgetState {
                ceiling_micro_usd: MicroDollars(100),
                settled_micro_usd: MicroDollars(0),
                estimated_micro_usd: MicroDollars(0),
                reserved_micro_usd: MicroDollars(0),
                unpriced_calls: 1,
                priced_calls: 0,
                unpriced_unheld_calls: 0,
            },
            "OBSERVED the figures after a team call on an API key; EXPECTED one call whose cost \
             is not known, none priced, nothing settled, estimated or reserved"
        );
    }

    /// integration's note on the contract (VIBE-3167): the reader refuses a
    /// state with more unheld calls than unpriced calls, so the one producer
    /// must never build one, or its refusal would lose its figures.
    #[test]
    fn every_state_the_gate_builds_decodes() {
        let ledgers = [
            RunLedger::default(),
            RunLedger {
                settled_micros: 40,
                estimated_micros: 3,
                unpriced_calls: 2,
                unchecked_calls: 1,
                counted_calls: 4,
                api_key_unpriced_calls: 2,
                facts: 7,
            },
            RunLedger {
                unpriced_calls: 1,
                api_key_unpriced_calls: 1,
                facts: 1,
                ..RunLedger::default()
            },
            RunLedger {
                unchecked_calls: 3,
                facts: 3,
                ..RunLedger::default()
            },
        ];
        for row in ledgers {
            // VIBE-3651 changed this fixture by name: the kept calls are
            // admitted before the ledger shows its row, since a call is no
            // longer admitted beside an API-key call with no amount that no
            // hold counts.
            let ledger = Arc::new(SwitchLedger::default());
            let gate = Arc::new(RunBudgetGate::new(ledger.clone()));
            // More kept calls with a fact than the ledger shows: the count of
            // unheld calls stops at zero.
            for _ in 0..3 {
                let mut hold = gate
                    .admit_for(
                        "local",
                        "commission",
                        &budget(100),
                        1,
                        PoolBilling::ApiKeyCanServe,
                    )
                    .unwrap();
                hold.dispatching(PoolBilling::ApiKeyCanServe);
                hold.keep(KeptCall::FactWithoutAmount);
            }
            ledger.set(row);
            let state = figures(&gate, "local", PoolBilling::ApiKeyCanServe);
            let wire = serde_json::to_string(&state).expect("the state encodes");
            let decoded: RunBudgetState = serde_json::from_str(&wire).unwrap_or_else(|error| {
                panic!("OBSERVED a state the gate built that does not decode ({error}): {wire}")
            });
            assert_eq!(decoded, state);
        }
    }
    /// One scripted step of [`Moving`]: what another call's end does to the
    /// ledger's row.
    type Step = Box<dyn FnOnce(&mut RunLedger) + Send>;

    /// A ledger that moves while the gate reads it (bug hunt A1,
    /// VIBE-3523). Each read answers the row as it stands and then runs the
    /// next scripted step. The gate reads its ledger with no lock held, so a
    /// step is the place where another call's fact is written and its
    /// reservation settled between the gate's read of the ledger and its
    /// look at the reservations.
    struct Moving {
        row: Mutex<RunLedger>,
        steps: Mutex<std::collections::VecDeque<Step>>,
        reads: Mutex<u64>,
    }

    impl std::fmt::Debug for Moving {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Moving").finish_non_exhaustive()
        }
    }

    impl Moving {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                row: Mutex::new(RunLedger::default()),
                steps: Mutex::default(),
                reads: Mutex::new(0),
            })
        }

        /// Run `step` after the next read that has no earlier step to run.
        fn then(&self, step: impl FnOnce(&mut RunLedger) + Send + 'static) {
            self.steps.lock().unwrap().push_back(Box::new(step));
        }

        /// Change the row now, as a fact written between two admissions.
        fn write(&self, change: impl FnOnce(&mut RunLedger)) {
            change(&mut self.row.lock().unwrap());
        }

        fn reads(&self) -> u64 {
            *self.reads.lock().unwrap()
        }

        fn read(&self) -> Result<RunLedger, String> {
            *self.reads.lock().unwrap() += 1;
            let answer = *self.row.lock().unwrap();
            let step = self.steps.lock().unwrap().pop_front();
            if let Some(step) = step {
                let mut row = self.row.lock().unwrap();
                step(&mut row);
            }
            Ok(answer)
        }
    }

    impl PersonalUsageSink for Moving {
        fn record(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _outcome: &hv_contracts::ports::inference::InferenceOutcome,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn record_interrupted(
            &self,
            _identity: &super::super::NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<hv_contracts::ports::inference::CapacityClass>,
        ) -> UsageFact {
            UsageFact::WithoutAmount
        }

        fn commission_ledger(&self, _scope: &str, _commission: &str) -> Result<RunLedger, String> {
            self.read()
        }

        fn session_ledger(&self, _scope: &str, _session: &str) -> Result<RunLedger, String> {
            self.read()
        }
    }

    /// A fact of `micros` settled micro-dollars is written to the row.
    fn fact_written(row: &mut RunLedger, micros: u64) {
        row.settled_micros += micros;
        row.counted_calls += 1;
        row.facts += 1;
    }

    /// The omitted charge, under `key`: a call of 80 is in flight against a
    /// ceiling of 100. While the next admission reads the ledger, the call's
    /// fact is written and its reservation released, so the 80 is in neither
    /// figure the admission had looked at. The next call asks 30 and must be
    /// refused with the true figures.
    fn the_moved_charge_is_counted(key: &BudgetKey) {
        let sink = Moving::new();
        let gate = Arc::new(RunBudgetGate::new(sink.clone()));
        let pool = PoolBilling::SubscriptionOnly;
        let first = gate
            .admit_keyed("local", key, &budget(100), 80, pool)
            .expect("80 fits a ceiling of 100");
        sink.then(move |row| {
            fact_written(row, 80);
            first.release();
        });
        let (detail, state) = match gate.admit_keyed("local", key, &budget(100), 30, pool) {
            Err(InferenceError::Capacity {
                detail,
                run_budget: Some(state),
                ..
            }) => (detail, state),
            other => panic!(
                "OBSERVED {other:?}; EXPECTED the over-budget refusal with its figures: 80 settled and 30 asked pass the ceiling of 100, and the 80 moved from reserved to settled while the ledger was read"
            ),
        };
        assert_eq!(detail.as_str(), REFUSED_DETAIL);
        assert_eq!(
            (
                state.settled_micro_usd,
                state.reserved_micro_usd,
                gate.open_reserved_of(key),
                sink.reads(),
            ),
            (MicroDollars(80), MicroDollars(0), 0, 3),
            "OBSERVED the refusal's settled and reserved figures, the key's open reservation and the ledger reads; EXPECTED 80 settled, nothing reserved, nothing opened for the refused call, and three reads (the first call's, this call's, and this call's again after the reservation was settled)"
        );
    }

    #[test]
    fn a_charge_that_moves_from_reserved_to_settled_during_the_read_is_counted_for_a_commission() {
        the_moved_charge_is_counted(&BudgetKey::commission("commission"));
    }

    #[test]
    fn a_charge_that_moves_from_reserved_to_settled_during_the_read_is_counted_for_a_session() {
        the_moved_charge_is_counted(&session_key());
    }

    /// The reread admits what fits: the same order under a ceiling of 200.
    /// The call is admitted on the second reading and reserved once.
    #[test]
    fn a_call_that_still_fits_after_the_reread_is_admitted_and_reserved_once() {
        let sink = Moving::new();
        let gate = Arc::new(RunBudgetGate::new(sink.clone()));
        let first = gate
            .admit("local", "commission", &budget(200), 80)
            .expect("80 fits a ceiling of 200");
        sink.then(move |row| {
            fact_written(row, 80);
            first.release();
        });
        let hold = gate
            .admit("local", "commission", &budget(200), 30)
            .expect("80 settled and 30 asked fit a ceiling of 200");
        assert_eq!(
            (
                hold.reserved_micros(),
                gate.open_reserved("commission"),
                sink.reads()
            ),
            (30, 30, 3),
            "OBSERVED the hold's amount, the open reservation and the ledger reads; EXPECTED one reservation of 30 and three reads (the first call's, this call's, and this call's again after the reservation was settled)"
        );
    }

    /// Keeping a reservation during the read still changes the key's
    /// reservation state. The reread admits what fits and leaves the old
    /// amount kept beside one new open reservation.
    fn a_kept_reservation_that_moves_during_the_read_is_counted(key: &BudgetKey) {
        let sink = Moving::new();
        let gate = Arc::new(RunBudgetGate::new(sink.clone()));
        let mut first = gate
            .admit_keyed("local", key, &budget(200), 80, PoolBilling::ApiKeyCanServe)
            .expect("80 fits a ceiling of 200");
        first.dispatching(PoolBilling::ApiKeyCanServe);
        sink.then(move |_row| first.keep(KeptCall::NoFact));
        let hold = gate
            .admit_keyed("local", key, &budget(200), 30, PoolBilling::ApiKeyCanServe)
            .expect("80 kept and 30 asked fit a ceiling of 200");
        assert_eq!(
            (
                hold.reserved_micros(),
                gate.open_reserved_of(key),
                gate.kept_reserved_of(key),
                sink.reads(),
            ),
            (30, 30, 80, 3),
            "OBSERVED the hold, open reservation, kept reservation and ledger reads; EXPECTED one new reservation of 30, the old 80 kept, and three reads after the kept reservation moved during the read"
        );
    }

    #[test]
    fn a_kept_reservation_that_moves_during_the_read_is_counted_for_a_commission() {
        a_kept_reservation_that_moves_during_the_read_is_counted(&BudgetKey::commission(
            "commission",
        ));
    }

    #[test]
    fn a_kept_reservation_that_moves_during_the_read_is_counted_for_a_session() {
        a_kept_reservation_that_moves_during_the_read_is_counted(&session_key());
    }

    /// The bound: a reservation of the key is settled during every read the
    /// admission makes. After [`LEDGER_READS_MAX`] reads the call is refused
    /// with the unread word and no figures, and nothing is reserved for it.
    #[test]
    fn reservations_that_keep_settling_refuse_the_call_with_no_figures() {
        let sink = Moving::new();
        let gate = Arc::new(RunBudgetGate::new(sink.clone()));
        let mut holds = Vec::new();
        for _ in 0..LEDGER_READS_MAX {
            holds.push(
                gate.admit("local", "commission", &budget(1_000), 10)
                    .expect("ten fits"),
            );
        }
        for hold in holds {
            sink.then(move |row| {
                fact_written(row, 10);
                hold.release();
            });
        }
        let reads_before = sink.reads();
        let (detail, figures) = match gate.admit("local", "commission", &budget(1_000), 10) {
            Err(InferenceError::Capacity {
                detail, run_budget, ..
            }) => (detail, run_budget),
            other => panic!(
                "OBSERVED {other:?}; EXPECTED a refusal: a reservation of the commission was settled during every one of the {LEDGER_READS_MAX} reads, so no reading of the ledger and the reservations was of one moment"
            ),
        };
        assert_eq!(
            (
                detail.as_str(),
                figures,
                gate.open_reserved("commission"),
                sink.reads() - reads_before,
            ),
            (UNREAD_DETAIL, None, 0, LEDGER_READS_MAX as u64),
            "OBSERVED the refusal's word and figures, the open reservation and this admission's ledger reads; EXPECTED the unread word, no figures, nothing reserved, and {LEDGER_READS_MAX} reads"
        );
    }

    // The control: another key's reservation settled during the read starts
    // no reread.
    #[test]
    fn another_keys_reservation_settled_during_the_read_starts_no_reread() {
        let sink = Moving::new();
        let gate = Arc::new(RunBudgetGate::new(sink.clone()));
        let other = gate
            .admit("local", "another-commission", &budget(100), 80)
            .expect("80 fits a ceiling of 100");
        sink.then(move |_row| other.release());
        let hold = gate
            .admit("local", "commission", &budget(100), 30)
            .expect("30 fits a ceiling of 100");
        assert_eq!(
            (hold.reserved_micros(), sink.reads()),
            (30, 2),
            "OBSERVED the hold's amount and the ledger reads; EXPECTED 30 and two reads, one for each admission"
        );
    }

    // The control for the other order: the fact is written first and the
    // call still holds its reservation. Its charge is then in both figures:
    // the sum is too high, never too low, until the reservation is released.
    #[test]
    fn while_a_settled_call_still_holds_its_reservation_its_charge_counts_twice_never_less() {
        let sink = Moving::new();
        let gate = Arc::new(RunBudgetGate::new(sink.clone()));
        let first = gate
            .admit("local", "commission", &budget(150), 80)
            .expect("80 fits a ceiling of 150");
        sink.write(|row| fact_written(row, 80));
        let state = match gate.admit("local", "commission", &budget(150), 30) {
            Err(InferenceError::Capacity {
                run_budget: Some(state),
                ..
            }) => state,
            other => panic!(
                "OBSERVED {other:?}; EXPECTED a refusal with figures while the settled call still holds its reservation"
            ),
        };
        assert_eq!(
            (state.settled_micro_usd, state.reserved_micro_usd),
            (MicroDollars(80), MicroDollars(80))
        );
        first.release();
        let hold = gate.admit("local", "commission", &budget(150), 30).expect(
            "80 settled and 30 asked fit a ceiling of 150 once the reservation is released",
        );
        assert_eq!(hold.reserved_micros(), 30);
    }
}

#[cfg(test)]
mod billing_words {
    use super::PoolBilling;

    /// The three words are the request record's CHECK (migration 0018): a
    /// changed word here is refused by the store at the first claim.
    #[test]
    fn the_pool_billings_words_are_the_request_records_three() {
        assert_eq!(
            [
                PoolBilling::SubscriptionOnly,
                PoolBilling::ApiKeyCanServe,
                PoolBilling::TeamSettled,
            ]
            .map(PoolBilling::wire),
            ["subscription_only", "api_key_can_serve", "team_settled"]
        );
    }
}
