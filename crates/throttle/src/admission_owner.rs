//! One admission authority joins pool turns with shared capacity rows.
//!
//! Tickets carry metadata only. A cancelled waiter and a completed guard each
//! return their reservation once. Audit uses private rows and never exports a
//! lease. The registered default remains legacy. Source: HV-TRR-37 / BEY-7980.
#![deny(clippy::await_holding_lock)]
// The driver adopts this private adapter in HV-TRR-45; no dispatch is enabled here.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use hv_contracts::ident::Id;
use hv_inference::accounts::view::AccountsView;
use hv_inference::admission::owner::burst::{BurstDecision, BurstRow};
use hv_inference::admission::owner::core::{
    AccountRef, AcquireRequest, AdmissionCore, Decision, Eligibility, Lease, LeaseId, LeaseOutcome,
    ModelFamily, Refusal, RefusalReason, Tick, Ticket,
};
use hv_inference::admission::owner::governor::GovernorRow;
use hv_inference::admission::owner::lane::LaneRow;
use hv_inference::admission::owner::paid::{PaidBank, PaidLease};
use hv_inference::admission::owner::person::{AdmissionRows, PersonKey};
use hv_inference::admission::owner::select::{select_account, ScoredCandidate, SelectionCounter};
use hv_inference::admission::owner::team::TeamBudgetAnswer;
use hv_inference::admission::owner::timers::PoolId;
use hv_inference::admission::trace::WaitTrace;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

/// The registered admission key; construction never changes its legacy default.
const ADMISSION_KEY: &str = "inference.runtime.admission";

/// The authority selected by the registered key; audit never grants a live lease.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Mode {
    #[default]
    Legacy,
    Audit,
    Owner,
}

impl Mode {
    /// Unknown settings fail closed by retaining the legacy authority.
    pub(crate) fn from_key(value: &str) -> Self {
        match value {
            "owner" => Self::Owner,
            "audit" => Self::Audit,
            _ => Self::Legacy,
        }
    }
}

/// Terminal release is opt-in; dropping a guard always releases remaining capacity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ReleaseAt {
    #[default]
    Drop,
    Terminal,
}

/// Bounded authority references accompany a turn without changing its fairness key.
#[derive(Clone, Debug)]
pub(crate) struct Authority {
    pub(crate) person: PersonKey,
    pub(crate) team: Id,
}

/// A concrete account-family lane has one configured ceiling and one adaptive row.
pub(crate) struct Lane {
    pub(crate) row: LaneRow,
    pub(crate) max_limit: f64,
    pub(crate) max_rpm: f64,
    pub(crate) paid: bool,
}

/// Shared rows are moved into one adapter and cannot be mutated outside its lock.
pub(crate) struct Rows {
    pub(crate) authority: AdmissionRows,
    pub(crate) lanes: BTreeMap<(AccountRef, ModelFamily), Lane>,
    pub(crate) burst: BurstRow,
    pub(crate) governor: GovernorRow,
    pub(crate) paid: PaidBank,
}

/// Router order contains account references only; the host refreshes it with routing facts.
pub(crate) struct Pool {
    pub(crate) core: AdmissionCore,
    pub(crate) view: Arc<AccountsView>,
    pub(crate) candidates: Vec<ScoredCandidate>,
}

/// Produce metadata-only router order using the merged HV-TRR-34 adapter seam.
/// All legacy inputs remain borrowed for this call; none enter a queued ticket.
#[allow(clippy::too_many_arguments)]
pub(crate) fn router_order(
    accounts: &[crate::config::AccountConfig],
    state: &crate::state::StateStore,
    snapshot: &crate::state::RoutingSnapshot,
    view: &AccountsView,
    family: &ModelFamily,
    now: Tick,
    fingerprint: Option<&str>,
    expiry_soon_secs: u64,
    strategy: crate::config::RoutingStrategy,
    burst_rpm_limit: u32,
    reserved: Option<&str>,
) -> Vec<ScoredCandidate> {
    let mut eligibility = Eligibility {
        prefer: None,
        prefer_until: now,
        bound: None,
        exclude: Vec::new(),
        paid_allowed: true,
    };
    let mut counter = SelectionCounter::new();
    let mut order = Vec::new();
    while let Some(account) = crate::admission_selector::select_for_grant(
        accounts,
        state,
        snapshot,
        view,
        family,
        &eligibility,
        now,
        fingerprint,
        expiry_soon_secs,
        strategy,
        burst_rpm_limit,
        reserved,
        &mut counter,
    )
    .account
    {
        eligibility.exclude.push(account.clone());
        order.push(ScoredCandidate {
            account,
            score: -(order.len() as f64),
            paid: false,
        });
    }
    order
}

/// An audit observation carries only the fields that can differ from a legacy grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Observation {
    Granted {
        account: AccountRef,
        family: ModelFamily,
        paid: bool,
    },
    Waiting,
    Refused(RefusalReason),
}

impl Observation {
    fn grant(lease: &Lease) -> Self {
        Self::Granted {
            account: lease.account.clone(),
            family: lease.family.clone(),
            paid: lease.paid,
        }
    }
}

/// Every differing field is counted once for each paired audit event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Difference {
    Decision,
    Account,
    Family,
    Paid,
    Refusal,
}

#[derive(Default)]
struct Audit {
    owner: Vec<Observation>,
    legacy: Vec<Observation>,
    compared: usize,
}

impl Audit {
    fn compare(&mut self, counters: &mut BTreeMap<Difference, u64>) {
        while let (Some(owner), Some(legacy)) = (
            self.owner.get(self.compared),
            self.legacy.get(self.compared),
        ) {
            let mut record = |kind| {
                let value = counters.entry(kind).or_default();
                *value = value.saturating_add(1);
            };
            match (owner, legacy) {
                (
                    Observation::Granted {
                        account: a,
                        family: f,
                        paid: p,
                    },
                    Observation::Granted {
                        account: b,
                        family: g,
                        paid: q,
                    },
                ) => {
                    if a != b {
                        record(Difference::Account);
                    }
                    if f != g {
                        record(Difference::Family);
                    }
                    if p != q {
                        record(Difference::Paid);
                    }
                }
                (Observation::Refused(a), Observation::Refused(b)) => {
                    if a != b {
                        record(Difference::Refusal);
                    }
                }
                (a, b) if a != b => record(Difference::Decision),
                _ => {}
            }
            self.compared += 1;
        }
    }
}

type Key = (PoolId, Ticket);
type Answer = Result<Lease, Refusal>;

struct Reservation {
    person: PersonKey,
    lane: (AccountRef, ModelFamily),
    paid: Option<PaidLease>,
}

struct PoolState {
    pool: Pool,
    timer: watch::Sender<Option<Tick>>,
}

struct State {
    pools: BTreeMap<PoolId, PoolState>,
    rows: Rows,
    contexts: BTreeMap<Key, Authority>,
    live: BTreeMap<Key, Reservation>,
    waiters: BTreeMap<Key, oneshot::Sender<Answer>>,
    audits: BTreeMap<Key, Audit>,
    differences: BTreeMap<Difference, u64>,
    selection: SelectionCounter,
    // A release attempt is observable independently of idempotent row arithmetic.
    #[cfg(test)]
    releases: BTreeMap<Key, u64>,
}

impl State {
    fn retire(&mut self, key: Key) {
        if let Some(reservation) = self.live.remove(&key) {
            self.rows.authority.release_person(&reservation.person);
            if let Some(lane) = self.rows.lanes.get_mut(&reservation.lane) {
                lane.row.release();
            }
            if let Some(lease) = reservation.paid {
                self.rows.paid.release(lease);
            }
        }
        self.contexts.remove(&key);
    }

    fn release(&mut self, key: Key, now: Tick) {
        #[cfg(test)]
        {
            *self.releases.entry(key).or_default() += 1;
        }
        self.retire(key);
        self.transition(key.0, now, None, None, Some(LeaseId(key.1 .0)));
        self.drain(now);
    }

    fn cancel(&mut self, key: Key, now: Tick) {
        self.waiters.remove(&key);
        self.retire(key);
        self.audits.remove(&key);
        self.transition(key.0, now, None, Some(key.1), None);
        self.drain(now);
    }

    fn drain(&mut self, now: Tick) {
        // A shared person release or team refresh can unblock another pool.
        let pools: Vec<_> = self.pools.keys().copied().collect();
        for pool in pools {
            self.transition(pool, now, None, None, None);
        }
    }

    fn transition(
        &mut self,
        pool: PoolId,
        now: Tick,
        new: Option<(AcquireRequest, Authority)>,
        cancel: Option<Ticket>,
        release: Option<LeaseId>,
    ) -> Option<Decision> {
        let pool_state = self.pools.get_mut(&pool)?;
        let mut row_wake = None;
        let mut earliest = |wake: Tick| {
            if wake > now {
                row_wake = Some(row_wake.map_or(wake, |prior: Tick| prior.min(wake)));
            }
        };
        let (request, authority) = match new {
            Some((request, authority)) => (Some(request), Some(authority)),
            None => (None, None),
        };
        let (decision, step) = pool_state.pool.core.complete_feasible(
            now,
            request,
            cancel,
            release,
            Some(pool_state.pool.view.clone()),
            |ticket, request| {
                let key = (pool, ticket);
                let context = self.contexts.get(&key).or(authority.as_ref())?;
                if self.rows.authority.check_team(&context.team).is_err()
                    || !self
                        .rows
                        .authority
                        .person(&context.person)
                        .is_some_and(|row| row.admits())
                {
                    return None;
                }
                // Probe rate capacity on a small row copy. Failure consumes no token.
                let mut governor = self.rows.governor.clone();
                if !governor.try_take(now) {
                    earliest(governor.next_ready(now));
                    return None;
                }
                let (configured, adaptive, active) = self.rows.paid.limits();
                let mut eligibility = request.eligibility.clone();
                for candidate in &pool_state.pool.candidates {
                    let lane_key = (candidate.account.clone(), request.family.clone());
                    let Some(lane) = self.rows.lanes.get_mut(&lane_key) else {
                        eligibility.exclude.push(candidate.account.clone());
                        continue;
                    };
                    let burst = self
                        .rows
                        .burst
                        .check(now, &candidate.account, &request.family);
                    if let BurstDecision::Delayed { retry_at, .. } = burst {
                        earliest(retry_at);
                    }
                    let free = lane.row.has_free_slot(lane.max_limit, lane.max_rpm);
                    let snapshot = lane.row.current_snapshot();
                    if snapshot.rpm_tokens < 1.0 {
                        let delay =
                            ((1.0 - snapshot.rpm_tokens) * 60_000.0 / snapshot.rpm).ceil() as u64;
                        earliest(Tick(now.0.saturating_add(delay.max(1))));
                    }
                    if !free
                        || !matches!(burst, BurstDecision::Allowed)
                        || (lane.paid
                            && (!eligibility.paid_allowed || active >= configured.min(adaptive)))
                    {
                        eligibility.exclude.push(candidate.account.clone());
                    }
                }
                let account = select_account(
                    &pool_state.pool.view,
                    &request.family,
                    &eligibility,
                    now,
                    &pool_state.pool.candidates,
                    &mut self.selection,
                )
                .account?;
                let lane_key = (account.clone(), request.family.clone());
                let lane = self.rows.lanes.get_mut(&lane_key)?;
                // All fallible predicates have completed under this same lock.
                let prior_lane = lane.row.clone();
                if !lane.row.try_acquire(lane.max_limit, lane.max_rpm) {
                    return None;
                }
                if self
                    .rows
                    .authority
                    .reserve_person(&context.person, None)
                    .is_err()
                {
                    lane.row = prior_lane;
                    return None;
                }
                let paid = if lane.paid {
                    // The bank never parks here: FairQueue owns every waiting turn.
                    let grant = self
                        .rows
                        .paid
                        .enqueue(self.selection.passes())
                        .grants
                        .into_iter()
                        .next();
                    match grant {
                        Some(grant) => Some(grant.lease),
                        None => {
                            self.rows.paid.cancel(self.selection.passes());
                            self.rows.authority.release_person(&context.person);
                            lane.row = prior_lane;
                            return None;
                        }
                    }
                } else {
                    None
                };
                self.rows.governor = governor;
                self.rows.burst.record_start(now, &account, &request.family);
                self.live.insert(
                    key,
                    Reservation {
                        person: context.person.clone(),
                        lane: lane_key,
                        paid,
                    },
                );
                Some((account, lane.paid))
            },
        );
        let wake = step.next_wake.into_iter().chain(row_wake).min();
        pool_state.timer.send_replace(wake);
        let mut failed = Vec::new();
        for grant in step.grants {
            let key = (pool, grant.ticket);
            if let Some(audit) = self.audits.get_mut(&key) {
                audit.owner.push(Observation::grant(&grant.lease));
                audit.compare(&mut self.differences);
            } else if self
                .waiters
                .remove(&key)
                .is_none_or(|tx| tx.send(Ok(grant.lease)).is_err())
            {
                failed.push(key);
            }
        }
        for (ticket, refusal) in step.expired {
            let key = (pool, ticket);
            self.contexts.remove(&key);
            if let Some(audit) = self.audits.get_mut(&key) {
                audit
                    .owner
                    .push(Observation::Refused(refusal.reason.clone()));
                audit.compare(&mut self.differences);
            } else if let Some(tx) = self.waiters.remove(&key) {
                let _ = tx.send(Err(refusal));
            }
        }
        // Raw leases have no destructor. Failed sends can be reconciled under
        // this lock without dropping a guard that would acquire it recursively.
        for key in failed {
            self.retire(key);
            self.transition(pool, now, None, Some(key.1), None);
        }
        decision
    }
}

struct Shared {
    mode: Mode,
    release_at: ReleaseAt,
    epoch: Instant,
    state: Mutex<State>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    // Read only after taking the state lock, so concurrent events retain tick order.
    fn now(&self) -> Tick {
        Tick(self.epoch.elapsed().as_millis().min(u64::MAX as u128) as u64)
    }
}

/// One host owns all pools and their shared person, team, and physical-account rows.
#[derive(Clone)]
pub(crate) struct AdmissionOwner {
    shared: Arc<Shared>,
}

/// Only owner mode returns a future capable of producing a live lease.
pub(crate) enum Admission {
    Legacy,
    Audit(Option<Ticket>),
    Owner(Waiting),
}

impl AdmissionOwner {
    /// Move empty capacity rows into one authority; call from the host Tokio runtime.
    /// Audit must receive its own rows, never the legacy authority's reservations.
    pub(crate) fn new(
        mode: Mode,
        release_at: ReleaseAt,
        pools: BTreeMap<PoolId, Pool>,
        rows: Rows,
    ) -> Self {
        let mut receivers = Vec::new();
        let pools = pools
            .into_iter()
            .map(|(id, pool)| {
                let (timer, rx) = watch::channel(None);
                receivers.push((id, rx));
                (id, PoolState { pool, timer })
            })
            .collect();
        let shared = Arc::new(Shared {
            mode,
            release_at,
            epoch: Instant::now(),
            state: Mutex::new(State {
                pools,
                rows,
                contexts: BTreeMap::new(),
                live: BTreeMap::new(),
                waiters: BTreeMap::new(),
                audits: BTreeMap::new(),
                differences: BTreeMap::new(),
                selection: SelectionCounter::new(),
                #[cfg(test)]
                releases: BTreeMap::new(),
            }),
        });
        if mode != Mode::Legacy {
            for (pool, mut rx) in receivers {
                let owner = Arc::downgrade(&shared);
                let epoch = shared.epoch;
                tokio::spawn(async move {
                    loop {
                        let wake = (*rx.borrow_and_update())
                            .and_then(|Tick(ms)| epoch.checked_add(Duration::from_millis(ms)));
                        match wake {
                            Some(deadline) => tokio::select! {
                                changed = rx.changed() => { if changed.is_err() { break; } }
                                _ = tokio::time::sleep_until(deadline) => {
                                    let Some(owner) = owner.upgrade() else { break };
                                    let mut state = owner.lock();
                                    let now = owner.now();
                                    state.transition(pool, now, None, None, None);
                                }
                            },
                            None => {
                                if rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        }
        Self { shared }
    }

    /// Enqueue synchronously so dropping even an unpolled future cancels its ticket.
    /// The optional legacy observation is compared only in audit mode.
    pub(crate) fn acquire(
        &self,
        pool: PoolId,
        request: AcquireRequest,
        authority: Authority,
        legacy: Option<Observation>,
    ) -> Admission {
        if self.shared.mode == Mode::Legacy {
            return Admission::Legacy;
        }
        let mut state = self.shared.lock();
        let now = self.shared.now();
        let decision = state
            .transition(pool, now, Some((request, authority.clone())), None, None)
            .unwrap_or_else(|| Decision::Refused(cancelled()));
        let ticket = match &decision {
            Decision::Granted(lease) => Some(Ticket(lease.id.0)),
            Decision::Parked(ticket) => Some(*ticket),
            Decision::Refused(_) => None,
        };
        if let Some(ticket) = ticket {
            state.contexts.insert((pool, ticket), authority);
        }
        if self.shared.mode == Mode::Audit {
            let observed = match decision {
                Decision::Granted(ref lease) => Observation::grant(lease),
                Decision::Parked(_) => Observation::Waiting,
                Decision::Refused(ref refusal) => Observation::Refused(refusal.reason.clone()),
            };
            let mut audit = Audit {
                owner: vec![observed],
                legacy: legacy.into_iter().collect(),
                compared: 0,
            };
            audit.compare(&mut state.differences);
            if let Some(ticket) = ticket {
                state.audits.insert((pool, ticket), audit);
            }
            return Admission::Audit(ticket);
        }
        let (tx, rx) = oneshot::channel();
        match decision {
            Decision::Parked(ticket) => {
                state.waiters.insert((pool, ticket), tx);
            }
            Decision::Granted(lease) => {
                let _ = tx.send(Ok(lease));
            }
            Decision::Refused(refusal) => {
                let _ = tx.send(Err(refusal));
            }
        }
        Admission::Owner(Waiting {
            shared: self.shared.clone(),
            key: ticket.map(|ticket| (pool, ticket)),
            rx,
        })
    }

    /// Record the next legacy audit event without exporting a shadow lease.
    pub(crate) fn observe_legacy(&self, pool: PoolId, ticket: Ticket, observed: Observation) {
        if self.shared.mode != Mode::Audit {
            return;
        }
        let mut state = self.shared.lock();
        let State {
            audits,
            differences,
            ..
        } = &mut *state;
        if let Some(audit) = audits.get_mut(&(pool, ticket)) {
            audit.legacy.push(observed);
            audit.compare(differences);
        }
    }

    /// Retire one shadow turn on the legacy terminal event or cancellation.
    pub(crate) fn finish_audit(&self, pool: PoolId, ticket: Ticket) {
        if self.shared.mode == Mode::Audit {
            let mut state = self.shared.lock();
            let now = self.shared.now();
            state.cancel((pool, ticket), now);
        }
    }

    /// Refresh authoritative team answers and reevaluate every pool in the same call.
    pub(crate) fn refresh_team(&self, team: &Id, answer: TeamBudgetAnswer) {
        let mut state = self.shared.lock();
        let now = self.shared.now();
        state.rows.authority.refresh_team_budget(team, answer);
        state.drain(now);
    }

    /// Refresh a person cap without replacing its live reservations, then drain all pools.
    pub(crate) fn refresh_person(&self, person: &PersonKey, cap: u32, revision: u64) {
        let mut state = self.shared.lock();
        let now = self.shared.now();
        state
            .rows
            .authority
            .refresh_person_cap(person, cap, revision);
        state.drain(now);
    }

    /// Publish metadata-only routing facts and reevaluate existing turns without requeueing.
    pub(crate) fn refresh_routing(
        &self,
        pool: PoolId,
        view: Arc<AccountsView>,
        candidates: Vec<ScoredCandidate>,
    ) {
        let mut state = self.shared.lock();
        let now = self.shared.now();
        if let Some(pool) = state.pools.get_mut(&pool) {
            pool.pool.view = view;
            pool.pool.candidates = candidates;
        }
        state.drain(now);
    }

    /// Report sorted divergence keys and event totals without request content.
    pub(crate) fn differences(&self) -> BTreeMap<Difference, u64> {
        self.shared.lock().differences.clone()
    }
}

fn cancelled() -> Refusal {
    Refusal {
        reason: RefusalReason::Cancelled,
        waits: WaitTrace::default(),
    }
}

/// A waiting future owns cancellation until it transfers its lease to a guard.
pub(crate) struct Waiting {
    shared: Arc<Shared>,
    key: Option<Key>,
    rx: oneshot::Receiver<Answer>,
}

impl Future for Waiting {
    type Output = Result<LeaseGuard, Refusal>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Ok(lease))) => {
                let key = self.key.take();
                Poll::Ready(Ok(LeaseGuard {
                    shared: self.shared.clone(),
                    key,
                    lease,
                }))
            }
            Poll::Ready(result) => {
                if let Some(key) = self.key.take() {
                    let mut state = self.shared.lock();
                    let now = self.shared.now();
                    state.cancel(key, now);
                }
                Poll::Ready(Err(match result {
                    Ok(Err(refusal)) => refusal,
                    _ => cancelled(),
                }))
            }
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut state = self.shared.lock();
            let now = self.shared.now();
            state.cancel(key, now);
        }
    }
}

/// A noncloneable lease transfers its release right exactly once (INV-13).
pub(crate) struct LeaseGuard {
    shared: Arc<Shared>,
    key: Option<Key>,
    lease: Lease,
}

impl LeaseGuard {
    /// Borrow routing metadata; the release right stays in this guard.
    pub(crate) fn lease(&self) -> &Lease {
        &self.lease
    }

    /// Release at the registered terminal boundary, if enabled, at most once.
    pub(crate) fn terminal(&mut self, _outcome: LeaseOutcome) {
        if self.shared.release_at == ReleaseAt::Terminal {
            self.release();
        }
    }

    fn release(&mut self) {
        if let Some(key) = self.key.take() {
            let mut state = self.shared.lock();
            let now = self.shared.now();
            state.release(key, now);
        }
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_contracts::ident::Name;
    use hv_contracts::identity::{PrincipalKind, PrincipalRef};
    use hv_contracts::model::RequestClass;
    use hv_contracts::ports::inference::CapacityScope;
    use hv_inference::accounts::view::{AccountView, CredentialHandle};
    use hv_inference::admission::owner::core::{FairnessKey, PoolRow};
    use hv_inference::admission::owner::paid::PaidBankConfig;
    use hv_inference::admission::owner::person::PersonRow;
    use hv_inference::admission::owner::team::TeamRow;
    use std::collections::BTreeSet;

    fn account(value: &str) -> AccountRef {
        AccountRef::new(value).unwrap()
    }
    fn family(value: &str) -> ModelFamily {
        ModelFamily(Name::new(value).unwrap())
    }
    fn person(value: &str) -> PersonKey {
        PrincipalRef::new(PrincipalKind::Person, value, "team").unwrap()
    }
    fn authority(value: &str) -> Authority {
        Authority {
            person: person(value),
            team: Id::new("team").unwrap(),
        }
    }
    fn request(key: u64) -> AcquireRequest {
        AcquireRequest {
            class: RequestClass::Main,
            fairness: FairnessKey(key),
            family: family("claude"),
            eligibility: Eligibility {
                prefer: None,
                prefer_until: Tick(0),
                bound: None,
                exclude: vec![],
                paid_allowed: true,
            },
            deadline: Tick(60_000),
        }
    }
    fn fixture(mode: Mode, release_at: ReleaseAt, paid: bool) -> AdmissionOwner {
        let view = Arc::new(AccountsView {
            revision: 1,
            accounts: vec![AccountView {
                account: account("a"),
                credential: CredentialHandle(1),
                families: vec![family("claude")].into(),
                cooldown_until: None,
                family_cooldowns: Arc::from([]),
                quota_windows: Arc::from([]),
            }]
            .into(),
        });
        let pools = [PoolId(1), PoolId(2)]
            .into_iter()
            .map(|id| {
                (
                    id,
                    Pool {
                        core: AdmissionCore::new(
                            PoolRow::new(2, 16).unwrap(),
                            CapacityScope::Person,
                            view.clone(),
                        ),
                        view: view.clone(),
                        candidates: vec![ScoredCandidate {
                            account: account("a"),
                            score: 1.0,
                            paid,
                        }],
                    },
                )
            })
            .collect();
        let mut authority = AdmissionRows::new();
        for name in ["alice", "bob"] {
            authority.install_person(PersonRow::with_cap(person(name), 1, 1).unwrap());
        }
        authority.install_team(TeamRow::new(
            Id::new("team").unwrap(),
            TeamBudgetAnswer::allowed(1),
        ));
        let rows = Rows {
            authority,
            lanes: BTreeMap::from([(
                (account("a"), family("claude")),
                Lane {
                    row: LaneRow::new(8.0, 6000.0),
                    max_limit: 8.0,
                    max_rpm: 6000.0,
                    paid,
                },
            )]),
            burst: BurstRow::new(0),
            governor: GovernorRow::new(Tick(0), 100.0, 6000.0),
            paid: PaidBank::new(PaidBankConfig::new(2, 2, 2)),
        };
        AdmissionOwner::new(mode, release_at, pools, rows)
    }
    fn waiting(owner: &AdmissionOwner, pool: u64, key: u64, who: &str) -> Waiting {
        match owner.acquire(PoolId(pool), request(key), authority(who), None) {
            Admission::Owner(waiting) => waiting,
            _ => panic!("owner future"),
        }
    }
    fn live(owner: &AdmissionOwner) -> BTreeSet<Key> {
        owner.shared.lock().live.keys().copied().collect()
    }
    fn parked(owner: &AdmissionOwner) -> BTreeSet<Key> {
        owner.shared.lock().waiters.keys().copied().collect()
    }

    #[tokio::test(start_paused = true)]
    async fn inv13_waiter_drop_before_poll_and_after_handoff_returns_all_rows() {
        let owner = fixture(Mode::Owner, ReleaseAt::Drop, true);
        let held = waiting(&owner, 1, 1, "alice").await.unwrap();
        let queued = waiting(&owner, 1, 2, "alice");
        assert_eq!(parked(&owner), BTreeSet::from([(PoolId(1), Ticket(2))]));
        drop(queued);
        assert!(parked(&owner).is_empty());
        let handoff = waiting(&owner, 2, 3, "alice");
        drop(held);
        assert_eq!(live(&owner), BTreeSet::from([(PoolId(2), Ticket(1))]));
        // The channel contains a grant, but the future has never been polled.
        drop(handoff);
        assert!(live(&owner).is_empty());
        let state = owner.shared.lock();
        assert_eq!(state.rows.paid.limits(), (2, 2, 0));
        assert_eq!(
            state
                .rows
                .authority
                .person(&person("alice"))
                .unwrap()
                .in_flight,
            0
        );
        assert_eq!(
            state.rows.lanes[&(account("a"), family("claude"))]
                .row
                .current_snapshot()
                .in_flight,
            0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inv13_guard_releases_once_at_terminal_and_drop() {
        let owner = fixture(Mode::Owner, ReleaseAt::Terminal, true);
        let mut first = waiting(&owner, 1, 1, "alice").await.unwrap();
        let next = waiting(&owner, 2, 2, "alice");
        first.terminal(LeaseOutcome::Success);
        let next = next.await.unwrap();
        first.terminal(LeaseOutcome::Success);
        drop(first);
        assert_eq!(live(&owner), BTreeSet::from([(PoolId(2), Ticket(1))]));
        assert_eq!(
            owner.shared.lock().releases,
            BTreeMap::from([((PoolId(1), Ticket(1)), 1)]),
            "INV-13: release called exactly once"
        );
        drop(next);
        assert_eq!(
            owner.shared.lock().releases,
            BTreeMap::from([((PoolId(1), Ticket(1)), 1), ((PoolId(2), Ticket(1)), 1),]),
            "INV-13: each guard releases once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inv13_default_release_waits_for_drop() {
        let owner = fixture(Mode::Owner, ReleaseAt::default(), false);
        let mut held = waiting(&owner, 1, 1, "alice").await.unwrap();
        held.terminal(LeaseOutcome::Success);
        assert_eq!(live(&owner), BTreeSet::from([(PoolId(1), Ticket(1))]));
        drop(held);
        assert!(live(&owner).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn inv13_two_pools_share_person_team_and_paid_rows() {
        let owner = fixture(Mode::Owner, ReleaseAt::Drop, true);
        let first = waiting(&owner, 1, 1, "alice").await.unwrap();
        let blocked = waiting(&owner, 2, 2, "alice");
        let unrelated = waiting(&owner, 2, 3, "bob").await.unwrap();
        assert_eq!(
            live(&owner),
            BTreeSet::from([(PoolId(1), Ticket(1)), (PoolId(2), Ticket(2))])
        );
        assert_eq!(parked(&owner), BTreeSet::from([(PoolId(2), Ticket(1))]));
        assert_eq!(owner.shared.lock().rows.paid.limits(), (2, 2, 2));
        owner.refresh_team(
            &Id::new("team").unwrap(),
            TeamBudgetAnswer::refused(Some(2), None, "spent"),
        );
        drop(first);
        drop(unrelated);
        assert!(live(&owner).is_empty());
        assert_eq!(parked(&owner), BTreeSet::from([(PoolId(2), Ticket(1))]));
        owner.refresh_team(&Id::new("team").unwrap(), TeamBudgetAnswer::allowed(3));
        let granted = blocked.await.unwrap();
        assert_eq!(live(&owner), BTreeSet::from([(PoolId(2), Ticket(1))]));
        drop(granted);
        assert!(live(&owner).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn inv13_two_pool_concurrent_acquires_share_the_person_cap() {
        let owner = fixture(Mode::Owner, ReleaseAt::Drop, false);
        let barrier = std::sync::Barrier::new(2);
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                barrier.wait();
                waiting(&owner, 1, 1, "alice")
            });
            let second = scope.spawn(|| {
                barrier.wait();
                waiting(&owner, 2, 2, "alice")
            });
            (first.join().unwrap(), second.join().unwrap())
        });
        let winner = live(&owner);
        let (held, queued, remaining) = if winner == BTreeSet::from([(PoolId(1), Ticket(1))]) {
            assert_eq!(parked(&owner), BTreeSet::from([(PoolId(2), Ticket(1))]));
            (first, second, PoolId(2))
        } else {
            assert_eq!(winner, BTreeSet::from([(PoolId(2), Ticket(1))]));
            assert_eq!(parked(&owner), BTreeSet::from([(PoolId(1), Ticket(1))]));
            (second, first, PoolId(1))
        };
        drop(held);
        let granted = queued.await.unwrap();
        assert_eq!(live(&owner), BTreeSet::from([(remaining, Ticket(1))]));
        drop(granted);
    }

    #[tokio::test(start_paused = true)]
    async fn inv13_paid_ids_are_unique_across_pools_with_identical_ticket_numbers() {
        let owner = fixture(Mode::Owner, ReleaseAt::Drop, true);
        let first = waiting(&owner, 1, 1, "alice").await.unwrap();
        let second = waiting(&owner, 2, 2, "bob").await.unwrap();
        assert_eq!(
            live(&owner),
            BTreeSet::from([(PoolId(1), Ticket(1)), (PoolId(2), Ticket(1))])
        );
        assert_eq!(owner.shared.lock().rows.paid.limits(), (2, 2, 2));
        drop(first);
        drop(second);
        assert_eq!(owner.shared.lock().rows.paid.limits(), (2, 2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn governor_timer_grants_without_an_arrival_or_wall_clock_wait() {
        let owner = fixture(Mode::Owner, ReleaseAt::Drop, false);
        owner.shared.lock().rows.governor = GovernorRow::new(Tick(0), 1.0, 60.0);
        let first = waiting(&owner, 1, 1, "alice").await.unwrap();
        let second = waiting(&owner, 2, 2, "bob");
        assert_eq!(parked(&owner), BTreeSet::from([(PoolId(2), Ticket(1))]));
        tokio::time::advance(Duration::from_millis(1000)).await;
        let second = second.await.unwrap();
        assert_eq!(
            live(&owner),
            BTreeSet::from([(PoolId(1), Ticket(1)), (PoolId(2), Ticket(1))])
        );
        drop(first);
        drop(second);
    }

    #[tokio::test(start_paused = true)]
    async fn inv13_failed_handoff_returns_all_rows_before_the_next_turn() {
        let owner = fixture(Mode::Owner, ReleaseAt::Drop, true);
        let first = waiting(&owner, 1, 1, "alice").await.unwrap();
        let mut closed = waiting(&owner, 1, 2, "alice");
        closed.rx.close();
        let next = waiting(&owner, 2, 3, "alice");
        drop(first);
        let next = next.await.unwrap();
        assert_eq!(live(&owner), BTreeSet::from([(PoolId(2), Ticket(1))]));
        drop(closed);
        assert_eq!(live(&owner), BTreeSet::from([(PoolId(2), Ticket(1))]));
        drop(next);
        assert_eq!(owner.shared.lock().rows.paid.limits(), (2, 2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn one_pool_timer_expires_waiters_without_wall_clock_waits() {
        let owner = fixture(Mode::Owner, ReleaseAt::Drop, false);
        let held = waiting(&owner, 1, 1, "alice").await.unwrap();
        let mut req = request(2);
        req.deadline = Tick(10);
        let Admission::Owner(expiring) = owner.acquire(PoolId(2), req, authority("alice"), None)
        else {
            panic!("future")
        };
        assert_eq!(
            owner
                .shared
                .lock()
                .pools
                .iter()
                .filter_map(|(id, p)| p.timer.borrow().map(|wake| (*id, wake)))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([(PoolId(2), Tick(10))])
        );
        tokio::time::advance(Duration::from_millis(10)).await;
        assert!(matches!(
            expiring.await,
            Err(Refusal {
                reason: RefusalReason::Deadline,
                ..
            })
        ));
        assert!(parked(&owner).is_empty());
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn inv12_audit_counts_each_field_and_never_returns_a_lease() {
        let owner = fixture(Mode::Audit, ReleaseAt::Drop, true);
        let legacy = Observation::Granted {
            account: account("other"),
            family: family("other"),
            paid: false,
        };
        let Admission::Audit(Some(ticket)) =
            owner.acquire(PoolId(1), request(1), authority("alice"), Some(legacy))
        else {
            panic!("audit has no live grant")
        };
        assert_eq!(
            owner.differences(),
            BTreeMap::from([
                (Difference::Account, 1),
                (Difference::Family, 1),
                (Difference::Paid, 1),
            ])
        );
        let Admission::Audit(Some(queued)) = owner.acquire(
            PoolId(2),
            request(2),
            authority("alice"),
            Some(Observation::Waiting),
        ) else {
            panic!("shadow waiting")
        };
        owner.finish_audit(PoolId(1), ticket);
        owner.observe_legacy(
            PoolId(2),
            queued,
            Observation::Refused(RefusalReason::Deadline),
        );
        assert_eq!(
            owner.differences(),
            BTreeMap::from([
                (Difference::Decision, 1),
                (Difference::Account, 1),
                (Difference::Family, 1),
                (Difference::Paid, 1),
            ])
        );
        assert!(owner.shared.lock().waiters.is_empty());
        owner.finish_audit(PoolId(2), queued);
        assert!(live(&owner).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn rollback_key_remains_legacy_and_allocates_nothing() {
        assert_eq!(ADMISSION_KEY, "inference.runtime.admission");
        assert_eq!(Mode::default(), Mode::Legacy);
        assert_eq!(Mode::from_key("legacy"), Mode::Legacy);
        let owner = fixture(Mode::default(), ReleaseAt::Drop, false);
        assert!(matches!(
            owner.acquire(PoolId(1), request(1), authority("alice"), None),
            Admission::Legacy
        ));
        assert!(live(&owner).is_empty());
        assert!(parked(&owner).is_empty());
        assert!(owner.differences().is_empty());
    }
}
