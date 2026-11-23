//! HV-TRR-38 simulation evidence for the pure admission owner.
//!
//! The checker quotes the runtime architecture definitions under test.
//!
//! * **INV-03:** within each fairness key, a request never gets capacity while
//!   an older eligible ticket of that key waits; a newcomer cannot skip a fair
//!   turn; an ineligible ticket is skipped without losing its place.
//! * **INV-13:** the live leases of a kind never exceed its limit; a lease is
//!   released exactly once.
//! * **INV-14:** after each owner call, no eligible waiter remains parked while
//!   capacity for it is free.
//! * **CT-2:** wake-ups for each release equal the grants of that release.
//!
//! The model below is a separate event-ledger implementation. It never reads
//! the owner's private fields. It tracks tickets, requests, queue turns, and
//! live leases from the public results returned by each call.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use hv_contracts::ident::Name;
use hv_contracts::ports::inference::{CapacityCause, CapacityScope};
use hv_inference::accounts::view::{AccountView, AccountsView, CredentialHandle};
use hv_inference::admission::owner::core::{
    AccountRef, AcquireRequest, Acquisition, AdmissionCore, Decision, Eligibility, FairnessKey,
    LeaseId, LeaseOutcome, ModelFamily, PoolRow, RefusalReason, RequestClass, Step, Tick, Ticket,
};

const FAMILY_A: &str = "family-a";
const FAMILY_B: &str = "family-b";
const ACCOUNT_A: &str = "account-a";
const ACCOUNT_B: &str = "account-b";

/// AdmissionCore::tick drains to a fixed point. One owner call is therefore
/// enough to serve an eligible waiter when its required slot becomes free.
const STARVATION_ELIGIBLE_SERVICE_OPPORTUNITY_BOUND: usize = 1;

#[derive(Clone, Debug)]
struct Waiting {
    ticket: Ticket,
    request: AcquireRequest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GrantInfo {
    ticket: Ticket,
    lease: LeaseId,
    account: AccountRef,
    family: ModelFamily,
}

#[derive(Debug, Default)]
struct ExpectedStep {
    grants: Vec<GrantInfo>,
    expired: BTreeSet<Ticket>,
}

#[derive(Debug)]
enum ExpectedDecision {
    Granted(GrantInfo),
    Parked(Ticket),
    RefusedDeadline,
    RefusedCapacity,
}

#[derive(Debug)]
enum Event {
    Acquire(AcquireRequest),
    Release(LeaseId, LeaseOutcome),
    Cancel(Ticket),
    SetView(Arc<AccountsView>),
    SetPool(PoolRow),
    Tick,
}

#[derive(Debug, Default)]
struct Counts {
    events: usize,
    releases: usize,
    wakeups: usize,
}

/// Public results and sent events form the only observation of the owner.
struct OwnerLedger {
    pool: PoolRow,
    view: Arc<AccountsView>,
    waiting: Vec<Waiting>,
    live: BTreeMap<LeaseId, GrantInfo>,
    granted_tickets: BTreeSet<Ticket>,
    released_leases: BTreeSet<LeaseId>,
}

impl OwnerLedger {
    fn new(pool: PoolRow, view: Arc<AccountsView>) -> Self {
        Self {
            pool,
            view,
            waiting: Vec::new(),
            live: BTreeMap::new(),
            granted_tickets: BTreeSet::new(),
            released_leases: BTreeSet::new(),
        }
    }

    fn remove_waiting(&mut self, ticket: Ticket) -> Option<Waiting> {
        let index = self
            .waiting
            .iter()
            .position(|waiting| waiting.ticket == ticket)?;
        Some(self.waiting.remove(index))
    }

    fn waiting_contains(&self, ticket: Ticket) -> bool {
        self.waiting.iter().any(|waiting| waiting.ticket == ticket)
    }

    fn step_grants(step: &Step) -> Vec<GrantInfo> {
        step.grants
            .iter()
            .map(|grant| GrantInfo {
                ticket: grant.ticket,
                lease: grant.lease.id,
                account: grant.lease.account.clone(),
                family: grant.lease.family.clone(),
            })
            .collect()
    }

    fn apply_expired(&mut self, step: &Step) {
        for (ticket, _) in &step.expired {
            self.remove_waiting(*ticket);
        }
    }

    fn check_inv03_for_waiting_grant(&self, now: Tick, grant: &GrantInfo) {
        let Some(index) = self
            .waiting
            .iter()
            .position(|waiting| waiting.ticket == grant.ticket)
        else {
            panic!(
                "INV-03: granted ticket {:?} was not waiting in the owner ledger",
                grant.ticket
            );
        };
        let request = &self.waiting[index].request;
        let older_eligible = self.waiting[..index].iter().any(|waiting| {
            waiting.request.fairness == request.fairness
                && request_is_eligible(&self.view, now, &waiting.request)
        });
        assert!(
            !older_eligible,
            "INV-03: a newer ticket skipped an older eligible ticket"
        );
    }

    fn check_inv03_for_direct_grant(&self, now: Tick, grant: &GrantInfo, request: &AcquireRequest) {
        let older_eligible = self.waiting.iter().any(|waiting| {
            waiting.request.fairness == request.fairness
                && request_is_eligible(&self.view, now, &waiting.request)
        });
        assert!(
            !older_eligible,
            "INV-03: a direct grant skipped an older eligible ticket"
        );
        assert!(
            !self.waiting_contains(grant.ticket),
            "INV-13: a direct grant left its ticket parked"
        );
    }

    fn record_grant(&mut self, grant: GrantInfo) {
        assert!(
            !self.released_leases.contains(&grant.lease),
            "INV-13: a lease id reappeared after release"
        );
        assert!(
            self.granted_tickets.insert(grant.ticket),
            "INV-13: a ticket received more than one grant"
        );
        assert!(
            self.live.insert(grant.lease, grant).is_none(),
            "INV-13: a live lease id was granted twice"
        );
    }

    fn apply_step_grants(&mut self, now: Tick, grants: &[GrantInfo]) {
        for grant in grants {
            self.check_inv03_for_waiting_grant(now, grant);
            let removed = self.remove_waiting(grant.ticket);
            assert!(
                removed.is_some(),
                "INV-03: a grant did not consume its waiting ticket"
            );
            self.record_grant(grant.clone());
        }
    }

    fn apply_acquire(&mut self, now: Tick, request: AcquireRequest, actual: &Acquisition) {
        self.apply_expired(&actual.step);
        let grants = Self::step_grants(&actual.step);
        self.apply_step_grants(now, &grants);
        match &actual.decision {
            Decision::Granted(lease) => {
                let grant = GrantInfo {
                    ticket: Ticket(lease.id.0),
                    lease: lease.id,
                    account: lease.account.clone(),
                    family: lease.family.clone(),
                };
                self.check_inv03_for_direct_grant(now, &grant, &request);
                self.record_grant(grant);
            }
            Decision::Parked(ticket) => {
                assert!(
                    !self.granted_tickets.contains(ticket),
                    "INV-13: a parked ticket was granted before it entered the queue"
                );
                self.waiting.push(Waiting {
                    ticket: *ticket,
                    request,
                });
            }
            Decision::Refused(_) => {}
        }
    }

    fn check_release(
        &self,
        now: Tick,
        lease: LeaseId,
        outcome: LeaseOutcome,
        grants: &[GrantInfo],
    ) {
        let waiting_before = &self.waiting;
        let wakeups: Vec<GrantInfo> = grants
            .iter()
            .filter(|grant| {
                waiting_before
                    .iter()
                    .any(|waiting| waiting.ticket == grant.ticket)
            })
            .cloned()
            .collect();
        assert_eq!(
            wakeups, grants,
            "CT-2: release wake-ups must equal the grants in its step"
        );
        let unique_tickets: BTreeSet<Ticket> = grants.iter().map(|grant| grant.ticket).collect();
        assert_eq!(
            unique_tickets.len(),
            grants.len(),
            "CT-2: a release returned the same wake-up more than once"
        );

        let live_before = self.live.contains_key(&lease);
        if !live_before {
            // A release of an id that is not live frees no slot. The owner
            // still drains at this call's tick, so a waiter that time made
            // eligible may take a slot that was ALREADY free; it may not take
            // more than those.
            let free_before = self.pool.max_in_flight().saturating_sub(self.live.len());
            assert!(
                grants.len() <= free_before,
                "INV-13: an unknown or already released lease freed capacity"
            );
        } else if matches!(outcome, LeaseOutcome::Failed)
            && self.live.len() == self.pool.max_in_flight()
            && waiting_before
                .iter()
                .any(|waiting| request_is_eligible(&self.view, now, &waiting.request))
        {
            assert!(
                !grants.is_empty(),
                "INV-13: a failed release of a live lease freed no capacity"
            );
        }
    }

    fn apply_release(&mut self, now: Tick, lease: LeaseId, outcome: LeaseOutcome, actual: &Step) {
        let grants = Self::step_grants(actual);
        self.check_release(now, lease, outcome, &grants);
        self.apply_expired(actual);
        if self.live.remove(&lease).is_some() {
            assert!(
                self.released_leases.insert(lease),
                "INV-13: a live lease was released more than once"
            );
        }
        self.apply_step_grants(now, &grants);
    }

    fn apply_cancel(&mut self, now: Tick, ticket: Ticket, actual: &Step) {
        self.remove_waiting(ticket);
        let lease = LeaseId(ticket.0);
        if self.live.remove(&lease).is_some() {
            assert!(
                self.released_leases.insert(lease),
                "INV-13: a cancelled lease was released more than once"
            );
        }
        self.apply_expired(actual);
        let grants = Self::step_grants(actual);
        self.apply_step_grants(now, &grants);
    }

    fn apply_view(&mut self, now: Tick, view: Arc<AccountsView>, actual: &Step) {
        self.view = view;
        self.apply_expired(actual);
        let grants = Self::step_grants(actual);
        self.apply_step_grants(now, &grants);
    }

    fn apply_pool(&mut self, now: Tick, pool: PoolRow, accepted: bool, actual: &Step) {
        if accepted {
            self.pool = pool;
        }
        self.apply_expired(actual);
        let grants = Self::step_grants(actual);
        self.apply_step_grants(now, &grants);
    }

    fn apply_tick(&mut self, now: Tick, actual: &Step) {
        self.apply_expired(actual);
        let grants = Self::step_grants(actual);
        self.apply_step_grants(now, &grants);
    }

    fn check_invariants(&self, now: Tick) {
        assert!(
            self.live.len() <= self.pool.max_in_flight(),
            "INV-13: live leases exceed the accepted pool limit"
        );
        if self.live.len() < self.pool.max_in_flight() {
            let eligible = self
                .waiting
                .iter()
                .find(|waiting| request_is_eligible(&self.view, now, &waiting.request));
            assert!(
                eligible.is_none(),
                "INV-14: an eligible waiter remains parked with free capacity"
            );
        }
    }
}

fn request_is_eligible(view: &AccountsView, now: Tick, request: &AcquireRequest) -> bool {
    request.deadline > now && Model::eligible_account(view, now, request).is_some()
}

/// Independent bookkeeping for one simulated owner epoch.
struct Model {
    pool: PoolRow,
    view: Arc<AccountsView>,
    keys: VecDeque<(FairnessKey, VecDeque<Ticket>)>,
    waiting: BTreeMap<Ticket, AcquireRequest>,
    live: BTreeMap<LeaseId, Ticket>,
    sequence: u64,
}

impl Model {
    fn new(pool: PoolRow, view: Arc<AccountsView>) -> Self {
        Self {
            pool,
            view,
            keys: VecDeque::new(),
            waiting: BTreeMap::new(),
            live: BTreeMap::new(),
            sequence: 0,
        }
    }

    fn outstanding(&self) -> usize {
        self.live.len() + self.waiting.len()
    }

    fn bound(&self) -> usize {
        self.pool
            .max_in_flight()
            .checked_add(self.pool.queue_capacity())
            .expect("test pool bound does not overflow")
    }

    fn push_waiting(&mut self, waiting: Waiting) {
        let key = waiting.request.fairness;
        self.waiting.insert(waiting.ticket, waiting.request);
        if let Some((_, tickets)) = self
            .keys
            .iter_mut()
            .find(|(candidate, _)| *candidate == key)
        {
            tickets.push_back(waiting.ticket);
        } else {
            self.keys.push_back((key, VecDeque::from([waiting.ticket])));
        }
    }

    fn remove_waiting(&mut self, ticket: Ticket) -> Option<AcquireRequest> {
        let request = self.waiting.remove(&ticket)?;
        let key_index = self
            .keys
            .iter()
            .position(|(_, tickets)| tickets.iter().any(|candidate| *candidate == ticket))
            .expect("model queue contains every waiting ticket");
        let (_, tickets) = &mut self.keys[key_index];
        let ticket_index = tickets
            .iter()
            .position(|candidate| *candidate == ticket)
            .expect("model queue contains the ticket once");
        tickets.remove(ticket_index);
        if tickets.is_empty() {
            self.keys.remove(key_index);
        }
        Some(request)
    }

    fn account_is_eligible(
        view: &AccountsView,
        now: Tick,
        request: &AcquireRequest,
        account: &AccountView,
    ) -> bool {
        if !account
            .families
            .iter()
            .any(|family| family == &request.family)
        {
            return false;
        }
        if account.cooldown_until.is_some_and(|until| until > now) {
            return false;
        }
        if account
            .family_cooldowns
            .iter()
            .any(|(family, until)| family == &request.family && *until > now)
        {
            return false;
        }
        if request
            .eligibility
            .exclude
            .iter()
            .any(|excluded| excluded == &account.account)
        {
            return false;
        }
        request
            .eligibility
            .bound
            .as_ref()
            .is_none_or(|bound| bound == &account.account)
            && view
                .accounts
                .iter()
                .any(|candidate| candidate.account == account.account)
    }

    fn eligible_account(
        view: &AccountsView,
        now: Tick,
        request: &AcquireRequest,
    ) -> Option<AccountRef> {
        let eligible =
            |account: &AccountView| Self::account_is_eligible(view, now, request, account);
        if request.eligibility.bound.is_none() {
            if let Some(preferred) = request.eligibility.prefer.as_ref() {
                let preferred_account = view
                    .accounts
                    .iter()
                    .find(|account| account.account == *preferred && eligible(account))
                    .map(|account| account.account.clone());
                if preferred_account.is_some() || now < request.eligibility.prefer_until {
                    return preferred_account;
                }
            }
        }
        view.accounts
            .iter()
            .find(|account| eligible(account))
            .map(|account| account.account.clone())
    }

    fn drain(&mut self, now: Tick) -> ExpectedStep {
        let expired: Vec<Ticket> = self
            .keys
            .iter()
            .flat_map(|(_, tickets)| tickets.iter().copied())
            .filter(|ticket| {
                self.waiting
                    .get(ticket)
                    .is_some_and(|request| request.deadline <= now)
            })
            .collect();
        let expired_set = expired.iter().copied().collect();
        for ticket in expired {
            self.remove_waiting(ticket);
        }

        let mut grants = Vec::new();
        while self.live.len() < self.pool.max_in_flight() {
            let selected = self
                .keys
                .iter()
                .enumerate()
                .find_map(|(key_index, (_, tickets))| {
                    tickets
                        .iter()
                        .enumerate()
                        .find_map(|(ticket_index, ticket)| {
                            self.waiting
                                .get(ticket)
                                .and_then(|request| {
                                    Self::eligible_account(&self.view, now, request)
                                })
                                .map(|_| (key_index, ticket_index, *ticket))
                        })
                });
            let Some((key_index, ticket_index, ticket)) = selected else {
                break;
            };

            let older_eligible = self.keys[key_index]
                .1
                .iter()
                .take(ticket_index)
                .any(|older| {
                    self.waiting.get(older).is_some_and(|request| {
                        Self::eligible_account(&self.view, now, request).is_some()
                    })
                });
            assert!(
                !older_eligible,
                "model: selected a turn while an older eligible ticket waited"
            );

            let (fairness, mut tickets) = self
                .keys
                .remove(key_index)
                .expect("selected model key exists");
            let selected_ticket = tickets
                .remove(ticket_index)
                .expect("selected model ticket exists");
            assert_eq!(selected_ticket, ticket);
            if !tickets.is_empty() {
                self.keys.push_back((fairness, tickets));
            }
            let request = self
                .waiting
                .remove(&ticket)
                .expect("selected model request exists");
            let account = Self::eligible_account(&self.view, now, &request)
                .expect("selected model request remains eligible");
            let lease = LeaseId(ticket.0);
            assert!(
                self.live.insert(lease, ticket).is_none(),
                "INV-13 model reused a live lease identity"
            );
            grants.push(GrantInfo {
                ticket,
                lease,
                account,
                family: request.family,
            });
        }

        ExpectedStep {
            grants,
            expired: expired_set,
        }
    }

    fn merge_steps(first: &mut ExpectedStep, second: ExpectedStep) {
        first.grants.extend(second.grants);
        first.expired.extend(second.expired);
    }

    fn acquire(&mut self, now: Tick, request: AcquireRequest) -> (ExpectedDecision, ExpectedStep) {
        let mut step = self.drain(now);
        if request.deadline <= now {
            return (ExpectedDecision::RefusedDeadline, step);
        }
        if self.outstanding() >= self.bound() {
            return (ExpectedDecision::RefusedCapacity, step);
        }
        self.sequence = self.sequence.checked_add(1).expect("model IDs exhausted");
        let ticket = Ticket(self.sequence);
        self.push_waiting(Waiting { ticket, request });
        let mut drained = self.drain(now);
        if let Some(index) = drained
            .grants
            .iter()
            .position(|grant| grant.ticket == ticket)
        {
            let grant = drained.grants.remove(index);
            Self::merge_steps(&mut step, drained);
            (ExpectedDecision::Granted(grant), step)
        } else {
            Self::merge_steps(&mut step, drained);
            (ExpectedDecision::Parked(ticket), step)
        }
    }

    fn release(&mut self, now: Tick, lease: LeaseId, _outcome: LeaseOutcome) -> ExpectedStep {
        self.live.remove(&lease);
        self.drain(now)
    }

    fn cancel(&mut self, now: Tick, ticket: Ticket) -> ExpectedStep {
        self.remove_waiting(ticket);
        let lease = LeaseId(ticket.0);
        self.live.remove(&lease);
        self.drain(now)
    }

    fn set_view(&mut self, now: Tick, view: Arc<AccountsView>) -> ExpectedStep {
        self.view = view;
        self.drain(now)
    }

    fn set_pool(&mut self, now: Tick, pool: PoolRow) -> (bool, ExpectedStep) {
        let accepted = self.live.len() <= pool.max_in_flight()
            && self.outstanding()
                <= pool
                    .max_in_flight()
                    .checked_add(pool.queue_capacity())
                    .expect("test pool bound does not overflow");
        if accepted {
            self.pool = pool;
        }
        (accepted, self.drain(now))
    }

    fn waiting_tickets(&self) -> Vec<Ticket> {
        self.waiting.keys().copied().collect()
    }

    fn live_leases(&self) -> Vec<LeaseId> {
        self.live.keys().copied().collect()
    }
}

struct Simulation {
    owner: AdmissionCore,
    ledger: OwnerLedger,
    model: Model,
    now: Tick,
    counts: Counts,
}

impl Simulation {
    fn new(pool: PoolRow, view: Arc<AccountsView>) -> Self {
        Self {
            owner: AdmissionCore::new(pool, CapacityScope::Person, view.clone()),
            ledger: OwnerLedger::new(pool, view.clone()),
            model: Model::new(pool, view),
            now: Tick(0),
            counts: Counts::default(),
        }
    }

    fn apply(&mut self, event: Event) {
        let now = self.now;
        match event {
            Event::Acquire(request) => {
                let actual = self.owner.acquire(now, request.clone());
                self.ledger.apply_acquire(now, request.clone(), &actual);
                self.ledger.check_invariants(now);
                let (expected_decision, expected_step) = self.model.acquire(now, request);
                compare_decision(&actual.decision, &expected_decision);
                compare_step(&actual.step, &expected_step);
            }
            Event::Release(lease, outcome) => {
                let actual = self.owner.release(now, lease, outcome);
                self.ledger.apply_release(now, lease, outcome, &actual);
                self.ledger.check_invariants(now);
                let expected = self.model.release(now, lease, outcome);
                compare_step(&actual, &expected);
                self.counts.releases += 1;
                self.counts.wakeups += actual.grants.len();
            }
            Event::Cancel(ticket) => {
                let actual = self.owner.cancel(now, ticket);
                self.ledger.apply_cancel(now, ticket, &actual);
                self.ledger.check_invariants(now);
                let expected = self.model.cancel(now, ticket);
                compare_step(&actual, &expected);
            }
            Event::SetView(view) => {
                let actual = self.owner.set_view(now, view.clone());
                self.ledger.apply_view(now, view.clone(), &actual);
                self.ledger.check_invariants(now);
                let expected = self.model.set_view(now, view);
                compare_step(&actual, &expected);
            }
            Event::SetPool(pool) => {
                let (actual_accepted, actual_step) = self.owner.set_pool(now, pool);
                self.ledger
                    .apply_pool(now, pool, actual_accepted, &actual_step);
                self.ledger.check_invariants(now);
                let (expected_accepted, expected_step) = self.model.set_pool(now, pool);
                assert_eq!(
                    actual_accepted, expected_accepted,
                    "differential: owner and model diverged (pool acceptance)"
                );
                compare_step(&actual_step, &expected_step);
            }
            Event::Tick => {
                let actual = self.owner.tick(now);
                self.ledger.apply_tick(now, &actual);
                self.ledger.check_invariants(now);
                let expected = self.model.drain(now);
                compare_step(&actual, &expected);
            }
        }
        self.counts.events += 1;
    }

    fn advance(&mut self, ticks: u64) {
        self.now = Tick(self.now.0.saturating_add(ticks));
    }
}

fn compare_decision(actual: &Decision, expected: &ExpectedDecision) {
    match (actual, expected) {
        (Decision::Granted(actual), ExpectedDecision::Granted(expected)) => {
            assert_eq!(
                actual.id,
                expected.lease,
                "differential: owner and model diverged (grant ticket)"
            );
            assert_eq!(
                actual.account,
                expected.account,
                "differential: owner and model diverged (selected account)"
            );
            assert_eq!(
                actual.family,
                expected.family,
                "differential: owner and model diverged (selected family)"
            );
        }
        (Decision::Parked(actual), ExpectedDecision::Parked(expected)) => {
            assert_eq!(
                actual,
                expected,
                "differential: owner and model diverged (parked ticket)"
            );
        }
        (Decision::Refused(actual), ExpectedDecision::RefusedDeadline) => {
            assert!(
                matches!(actual.reason, RefusalReason::Deadline),
                "differential: owner and model diverged (deadline refusal): {:?}",
                actual.reason
            );
        }
        (Decision::Refused(actual), ExpectedDecision::RefusedCapacity) => {
            assert!(
                matches!(
                    actual.reason,
                    RefusalReason::Capacity {
                        cause: CapacityCause::Concurrency,
                        scope: CapacityScope::Person,
                        retry_after_ms: None,
                    }
                ),
                "differential: owner and model diverged (capacity refusal): {:?}",
                actual.reason
            );
        }
        (actual, expected) => panic!(
            "differential: owner and model diverged (decision): actual={actual:?}, expected={expected:?}"
        ),
    }
}

fn compare_step(actual: &Step, expected: &ExpectedStep) {
    let actual_grants: Vec<GrantInfo> = actual
        .grants
        .iter()
        .map(|grant| GrantInfo {
            ticket: grant.ticket,
            lease: grant.lease.id,
            account: grant.lease.account.clone(),
            family: grant.lease.family.clone(),
        })
        .collect();
    assert_eq!(
        actual_grants, expected.grants,
        "differential: owner and model diverged (grant order or selected turn)"
    );
    let actual_expired = actual
        .expired
        .iter()
        .map(|(ticket, _)| *ticket)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        actual_expired, expected.expired,
        "differential: owner and model diverged (deadline expiry)"
    );
}

fn account(value: &str) -> AccountRef {
    AccountRef::new(value).expect("valid account reference")
}

fn family(value: &str) -> ModelFamily {
    ModelFamily(Name::new(value).expect("valid model family"))
}

fn view_for(mode: u64, now: Tick) -> Arc<AccountsView> {
    let family_a = family(FAMILY_A);
    let family_b = family(FAMILY_B);
    let a_cooldown = match mode {
        1 | 5 => Some(Tick(now.0.saturating_add(4))),
        _ => None,
    };
    let b_cooldown = match mode {
        2 | 5 => Some(Tick(now.0.saturating_add(4))),
        _ => None,
    };
    let a_families: Arc<[ModelFamily]> = match mode {
        3 => vec![family_a.clone()].into(),
        _ => vec![family_a.clone(), family_b.clone()].into(),
    };
    let b_families: Arc<[ModelFamily]> = match mode {
        4 => vec![family_b.clone()].into(),
        _ => vec![family_a.clone(), family_b.clone()].into(),
    };
    let a_family_cooldowns: Arc<[(ModelFamily, Tick)]> = if mode == 3 {
        vec![(family_b.clone(), Tick(now.0.saturating_add(4)))].into()
    } else {
        Vec::new().into()
    };
    let accounts: Arc<[AccountView]> = vec![
        AccountView {
            account: account(ACCOUNT_A),
            credential: CredentialHandle(1),
            families: a_families,
            cooldown_until: a_cooldown,
            family_cooldowns: a_family_cooldowns,
            quota_windows: Vec::new().into(),
        },
        AccountView {
            account: account(ACCOUNT_B),
            credential: CredentialHandle(2),
            families: b_families,
            cooldown_until: b_cooldown,
            family_cooldowns: Vec::new().into(),
            quota_windows: Vec::new().into(),
        },
    ]
    .into();
    Arc::new(AccountsView {
        revision: mode,
        accounts,
    })
}

fn eligibility() -> Eligibility {
    Eligibility {
        prefer: None,
        prefer_until: Tick(0),
        bound: None,
        exclude: Vec::new(),
        paid_allowed: false,
    }
}

fn request(key: u64, family_name: &str, class: RequestClass, deadline: Tick) -> AcquireRequest {
    AcquireRequest {
        class,
        fairness: FairnessKey(key),
        family: family(family_name),
        eligibility: eligibility(),
        deadline,
    }
}

fn random_request(rng: &mut Lcg, now: Tick) -> AcquireRequest {
    let class = match rng.high(6) {
        0 => RequestClass::Main,
        1 => RequestClass::Subagent,
        2 => RequestClass::Workflow,
        3 => RequestClass::Command,
        4 => RequestClass::Compaction,
        _ => RequestClass::Title,
    };
    let mut request = request(
        rng.high(5),
        if rng.high(2) == 0 { FAMILY_A } else { FAMILY_B },
        class,
        Tick(now.0.saturating_add(1 + rng.high(28))),
    );
    match rng.high(7) {
        0 => request.eligibility.bound = Some(account(ACCOUNT_A)),
        1 => request.eligibility.bound = Some(account(ACCOUNT_B)),
        2 => request.eligibility.exclude = vec![account(ACCOUNT_A)],
        3 => request.eligibility.exclude = vec![account(ACCOUNT_B)],
        4 => request.eligibility.exclude = vec![account(ACCOUNT_A), account(ACCOUNT_B)],
        5 => {
            request.eligibility.prefer = Some(account(ACCOUNT_A));
            request.eligibility.prefer_until = Tick(now.0.saturating_add(1 + rng.high(8)));
        }
        _ => request.eligibility.paid_allowed = true,
    }
    request
}

struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn high(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 32) % bound
    }
}

fn forced_event(index: usize, model: &Model, now: Tick) -> Option<Event> {
    match index {
        0 => Some(Event::SetPool(PoolRow::new(1, 8).expect("test pool"))),
        1 => Some(Event::Acquire(request(
            10,
            FAMILY_A,
            RequestClass::Main,
            Tick(now.0.saturating_add(100)),
        ))),
        2 => Some(Event::Acquire(request(
            10,
            FAMILY_A,
            RequestClass::Subagent,
            Tick(now.0.saturating_add(100)),
        ))),
        3 => Some(Event::Acquire(request(
            10,
            FAMILY_B,
            RequestClass::Workflow,
            Tick(now.0.saturating_add(100)),
        ))),
        4 => Some(Event::Acquire(request(
            20,
            FAMILY_A,
            RequestClass::Command,
            Tick(now.0.saturating_add(100)),
        ))),
        5 => Some(Event::SetView(view_for(5, now))),
        6 => Some(Event::Tick),
        7 => Some(Event::SetView(view_for(0, now))),
        8..=11 => {
            let lease = model
                .live_leases()
                .first()
                .copied()
                .unwrap_or(LeaseId(90_000 + index as u64));
            let outcome = match index {
                8 => LeaseOutcome::Success,
                9 => LeaseOutcome::Failed,
                10 => LeaseOutcome::Cancelled,
                _ => LeaseOutcome::Unknown,
            };
            Some(Event::Release(lease, outcome))
        }
        12 => Some(Event::Cancel(
            model
                .waiting_tickets()
                .first()
                .copied()
                .unwrap_or(Ticket(90_000)),
        )),
        13 => Some(Event::SetPool(PoolRow::new(2, 8).expect("test pool"))),
        14 => Some(Event::Tick),
        _ => None,
    }
}

fn random_event(rng: &mut Lcg, model: &Model, now: Tick) -> Event {
    match rng.high(100) {
        0..=39 => Event::Acquire(random_request(rng, now)),
        40..=59 => {
            let lease = model
                .live_leases()
                .get(rng.high(4) as usize)
                .copied()
                .unwrap_or(LeaseId(100_000 + rng.high(10_000)));
            let outcome = match rng.high(4) {
                0 => LeaseOutcome::Success,
                1 => LeaseOutcome::Failed,
                2 => LeaseOutcome::Cancelled,
                _ => LeaseOutcome::Unknown,
            };
            Event::Release(lease, outcome)
        }
        60..=69 => {
            let ticket = model
                .waiting_tickets()
                .get(rng.high(4) as usize)
                .copied()
                .unwrap_or(Ticket(100_000 + rng.high(10_000)));
            Event::Cancel(ticket)
        }
        70..=79 => Event::SetView(view_for(rng.high(6), now)),
        80..=89 => Event::SetPool(PoolRow::new(rng.high(4) as usize, 8).expect("test pool")),
        _ => Event::Tick,
    }
}

fn run_seed(seed: u64, event_count: usize) -> Counts {
    let mut simulation =
        Simulation::new(PoolRow::new(1, 8).expect("test pool"), view_for(0, Tick(0)));
    let mut rng = Lcg::new(seed);
    for index in 0..event_count {
        if index > 0 {
            simulation.advance(rng.high(4));
        }
        let event = forced_event(index, &simulation.model, simulation.now)
            .unwrap_or_else(|| random_event(&mut rng, &simulation.model, simulation.now));
        simulation.apply(event);
    }
    assert!(
        simulation.counts.events > 0,
        "seed {seed:#x} generated zero events"
    );
    assert!(
        simulation.counts.releases > 0,
        "seed {seed:#x} generated zero releases"
    );
    println!(
        "simulation seed {seed:#x}: events={} releases={} wakeups={}",
        simulation.counts.events, simulation.counts.releases, simulation.counts.wakeups
    );
    simulation.counts
}

#[test]
fn mixed_seeded_events_check_inv03_inv13_inv14_and_ct2() {
    let mut total = Counts::default();
    for seed in [0x38_u64, 0x391, 0x7948, 0xdead_beef] {
        let counts = run_seed(seed, 600);
        total.events += counts.events;
        total.releases += counts.releases;
        total.wakeups += counts.wakeups;
    }
    assert!(total.events > 0, "simulation corpus contains zero events");
    println!(
        "mixed simulation: events={} releases={} wakeups={}",
        total.events, total.releases, total.wakeups
    );
}

#[test]
fn inv03_guard_finds_newer_ticket_of_the_same_key() {
    let mut simulation =
        Simulation::new(PoolRow::new(1, 8).expect("test pool"), view_for(0, Tick(0)));
    simulation.apply(Event::Acquire(request(
        1,
        FAMILY_A,
        RequestClass::Main,
        Tick(100),
    )));
    simulation.apply(Event::Acquire(request(
        1,
        FAMILY_A,
        RequestClass::Title,
        Tick(100),
    )));
    simulation.apply(Event::Acquire(request(
        1,
        FAMILY_A,
        RequestClass::Subagent,
        Tick(100),
    )));
    assert_eq!(
        simulation.ledger.waiting.len(),
        2,
        "INV-03: guard did not park two same-key tickets"
    );
    assert!(
        simulation
            .ledger
            .waiting
            .iter()
            .all(|waiting| request_is_eligible(
                &simulation.ledger.view,
                simulation.now,
                &waiting.request
            )),
        "INV-03: guard did not leave two eligible same-key tickets waiting"
    );
    simulation.apply(Event::Release(LeaseId(1), LeaseOutcome::Success));
    assert!(simulation.counts.events > 0);
    println!("INV-03 guard events={}", simulation.counts.events);
}

#[test]
fn inv13_guard_finds_a_lease_that_was_not_released() {
    let mut simulation =
        Simulation::new(PoolRow::new(1, 8).expect("test pool"), view_for(0, Tick(0)));
    simulation.apply(Event::Acquire(request(
        1,
        FAMILY_A,
        RequestClass::Main,
        Tick(100),
    )));
    simulation.apply(Event::Acquire(request(
        2,
        FAMILY_A,
        RequestClass::Workflow,
        Tick(100),
    )));
    assert!(
        simulation.ledger.live.contains_key(&LeaseId(1)),
        "INV-13: guard did not create a live lease"
    );
    assert!(
        simulation
            .ledger
            .waiting
            .iter()
            .any(|waiting| request_is_eligible(
                &simulation.ledger.view,
                simulation.now,
                &waiting.request
            )),
        "INV-13: guard did not create an eligible waiter"
    );
    simulation.apply(Event::Release(LeaseId(1), LeaseOutcome::Failed));
    assert!(simulation.counts.events > 0);
    println!("INV-13 guard events={}", simulation.counts.events);
}

#[test]
fn inv13_guard_finds_an_unknown_or_repeated_release_that_frees_capacity() {
    let mut simulation =
        Simulation::new(PoolRow::new(1, 8).expect("test pool"), view_for(0, Tick(0)));
    simulation.apply(Event::Acquire(request(
        1,
        FAMILY_A,
        RequestClass::Main,
        Tick(100),
    )));
    simulation.apply(Event::Acquire(request(
        2,
        FAMILY_A,
        RequestClass::Workflow,
        Tick(100),
    )));
    simulation.apply(Event::Acquire(request(
        3,
        FAMILY_A,
        RequestClass::Command,
        Tick(100),
    )));
    assert_eq!(
        simulation.ledger.live.len(),
        simulation.ledger.pool.max_in_flight(),
        "INV-13: guard did not fill the pool"
    );
    assert_eq!(
        simulation.ledger.waiting.len(),
        2,
        "INV-13: guard did not leave two eligible waiters"
    );
    simulation.apply(Event::Release(LeaseId(90_000), LeaseOutcome::Unknown));
    simulation.apply(Event::Release(LeaseId(1), LeaseOutcome::Success));
    assert!(
        simulation.ledger.released_leases.contains(&LeaseId(1)),
        "INV-13: guard did not release the first lease"
    );
    assert_eq!(
        simulation.ledger.live.len(),
        simulation.ledger.pool.max_in_flight(),
        "INV-13: guard did not refill the pool from a waiter"
    );
    simulation.apply(Event::Release(LeaseId(1), LeaseOutcome::Success));
    assert_eq!(
        simulation.ledger.waiting.len(),
        1,
        "INV-13: a repeated release served a waiter"
    );
    assert!(simulation.counts.events > 0);
    println!(
        "INV-13 unknown-release guard events={}",
        simulation.counts.events
    );
}

#[test]
fn inv14_guard_finds_an_eligible_waiter_left_parked() {
    let mut simulation =
        Simulation::new(PoolRow::new(1, 8).expect("test pool"), view_for(0, Tick(0)));
    simulation.apply(Event::Acquire(request(
        1,
        FAMILY_A,
        RequestClass::Main,
        Tick(100),
    )));
    simulation.apply(Event::Acquire(request(
        2,
        FAMILY_A,
        RequestClass::Subagent,
        Tick(100),
    )));
    assert_eq!(
        simulation.ledger.live.len(),
        simulation.ledger.pool.max_in_flight(),
        "INV-14: guard did not fill the pool"
    );
    assert!(
        simulation
            .ledger
            .waiting
            .iter()
            .any(|waiting| request_is_eligible(
                &simulation.ledger.view,
                simulation.now,
                &waiting.request
            )),
        "INV-14: guard did not leave an eligible waiter"
    );
    simulation.apply(Event::Release(LeaseId(1), LeaseOutcome::Success));
    assert!(simulation.counts.events > 0);
    println!("INV-14 guard events={}", simulation.counts.events);
}

#[test]
fn ct2_guard_finds_an_extra_release_wakeup() {
    let mut simulation =
        Simulation::new(PoolRow::new(2, 8).expect("test pool"), view_for(0, Tick(0)));
    simulation.apply(Event::Acquire(request(
        1,
        FAMILY_A,
        RequestClass::Main,
        Tick(100),
    )));
    simulation.apply(Event::Acquire(request(
        2,
        FAMILY_A,
        RequestClass::Workflow,
        Tick(100),
    )));
    simulation.apply(Event::Acquire(request(
        3,
        FAMILY_A,
        RequestClass::Command,
        Tick(100),
    )));
    assert_eq!(
        simulation.ledger.live.len(),
        simulation.ledger.pool.max_in_flight(),
        "CT-2: guard did not fill the pool before release"
    );
    assert_eq!(
        simulation.ledger.waiting.len(),
        1,
        "CT-2: guard did not leave one wake-up waiting"
    );
    simulation.apply(Event::Release(LeaseId(1), LeaseOutcome::Unknown));
    assert!(simulation.counts.events > 0);
    println!("CT-2 guard events={}", simulation.counts.events);
}

#[test]
fn starvation_bound_counts_eligible_service_opportunities() {
    let mut blocked = Simulation::new(PoolRow::new(1, 8).expect("test pool"), view_for(0, Tick(0)));
    blocked.apply(Event::Acquire(request(
        1,
        FAMILY_A,
        RequestClass::Main,
        Tick(100),
    )));
    let mut blocked_request = request(2, FAMILY_A, RequestClass::Subagent, Tick(100));
    blocked_request.eligibility.bound = Some(account("account-never-published"));
    blocked.apply(Event::Acquire(blocked_request));
    let blocked_ticket = Ticket(2);
    let mut blocked_opportunities = 0;
    for _ in 0..8 {
        if blocked.ledger.waiting.iter().any(|waiting| {
            waiting.ticket == blocked_ticket
                && request_is_eligible(&blocked.ledger.view, blocked.now, &waiting.request)
        }) {
            blocked_opportunities += 1;
        }
        blocked.apply(Event::Tick);
        blocked.advance(1);
    }
    if blocked.ledger.waiting.iter().any(|waiting| {
        waiting.ticket == blocked_ticket
            && request_is_eligible(&blocked.ledger.view, blocked.now, &waiting.request)
    }) {
        blocked_opportunities += 1;
    }
    blocked.apply(Event::Release(LeaseId(1), LeaseOutcome::Success));
    assert_eq!(
        blocked_opportunities, 0,
        "required capacity never became free"
    );
    assert!(
        blocked
            .ledger
            .waiting
            .iter()
            .any(|waiting| waiting.ticket == blocked_ticket),
        "INV-14: blocked waiter disappeared before its required capacity became free"
    );

    let mut eligible =
        Simulation::new(PoolRow::new(1, 8).expect("test pool"), view_for(0, Tick(0)));
    eligible.apply(Event::Acquire(request(
        1,
        FAMILY_A,
        RequestClass::Main,
        Tick(100),
    )));
    eligible.apply(Event::Acquire(request(
        2,
        FAMILY_A,
        RequestClass::Subagent,
        Tick(100),
    )));
    let eligible_ticket = Ticket(2);
    let mut eligible_opportunities = 0;
    if eligible
        .ledger
        .waiting
        .iter()
        .any(|waiting| waiting.ticket == eligible_ticket)
    {
        eligible_opportunities += 1;
    }
    eligible.apply(Event::Release(LeaseId(1), LeaseOutcome::Success));
    assert!(
        !eligible
            .ledger
            .waiting
            .iter()
            .any(|waiting| waiting.ticket == eligible_ticket),
        "INV-14: eligible waiter remained parked after capacity became free"
    );
    assert!(eligible_opportunities <= STARVATION_ELIGIBLE_SERVICE_OPPORTUNITY_BOUND);
    assert!(eligible.counts.events > 0 && blocked.counts.events > 0);
    println!(
        "starvation simulation: events={} blocked_opportunities={} eligible_opportunities={} bound={}",
        blocked.counts.events + eligible.counts.events,
        blocked_opportunities,
        eligible_opportunities,
        STARVATION_ELIGIBLE_SERVICE_OPPORTUNITY_BOUND
    );
}
