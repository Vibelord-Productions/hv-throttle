//! Pure pool admission, fair turns, and exactly-once lease accounting.
//!
//! HV-TRR-30 implements the pool row only. Account snapshots supply routing
//! eligibility; lane, burst, governor, paid, and authority rows remain later
//! packages. This core is not wired to dispatch and authorizes no money.
//! All transitions use the caller's `Tick`; this module performs no effects.
//! Returned steps preserve every older grant and expiry, including on acquire.
//! IDs are local to one core lifetime; adapters must never mix owner epochs.

use std::collections::BTreeMap;
use std::sync::Arc;

pub use hv_contracts::account_identity::AccountRef;
use hv_contracts::ident::Name;
pub use hv_contracts::model::RequestClass;
use hv_contracts::ports::inference::{CapacityCause, CapacityScope};

use crate::accounts::view::{AccountView, AccountsView};
use crate::admission::trace::WaitTrace;

use super::queue::{FairQueue, Waiting};

/// Caller-supplied monotonic milliseconds; all values in one owner share an epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tick(pub u64);

/// An owner-local scheduling identity; attribution and priority never change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FairnessKey(pub u64);

/// A registered model-family name; it contains no request or credential material.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModelFamily(pub Name);

/// An owner-local ticket identity; cancellation and hand-off consume it once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticket(pub u64);

/// An owner-local lease identity; the owner accepts its release exactly once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseId(pub u64);

/// One acquisition turn; rotation preserves fairness and deadline, never class priority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquireRequest {
    /// Attribution only, never a scheduling weight.
    pub class: RequestClass,
    /// Identity used for round-robin turns.
    pub fairness: FairnessKey,
    /// Concrete family whose lane must have room.
    pub family: ModelFamily,
    /// Restrictions on a complete feasible lease.
    pub eligibility: Eligibility,
    /// Absolute expiry in the owner's monotonic time domain.
    pub deadline: Tick,
}

/// Routing restrictions only; a view or paid permission cannot authorize money.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eligibility {
    /// Soft sticky preference, valid until `prefer_until`.
    pub prefer: Option<AccountRef>,
    /// Expiry of soft affinity; never relaxes `bound`.
    pub prefer_until: Tick,
    /// Hard binding, which cannot yield to the affinity timer.
    pub bound: Option<AccountRef>,
    /// Accounts used by earlier attempts; none may receive this turn.
    pub exclude: Vec<AccountRef>,
    /// Permission to seek paid capacity, not a durable paid hold.
    pub paid_allowed: bool,
}

/// A complete capacity grant; not cloneable and never a money authorization.
#[derive(Debug, PartialEq, Eq)]
pub struct Lease {
    /// Identity used for exactly one release.
    pub id: LeaseId,
    /// The one selected account.
    pub account: AccountRef,
    /// The selected model-family lane.
    pub family: ModelFamily,
    /// Whether the grant also consumes configured and adaptive paid capacity.
    pub paid: bool,
    /// Each observed wait cause and its duration.
    pub waits: WaitTrace,
}

/// Exactly one acquisition result; an audit adapter must never act on a grant.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Capacity is assigned to the request.
    Granted(Lease),
    /// The request retains its place until a grant, expiry, or cancellation.
    Parked(Ticket),
    /// No capacity was assigned; the reason is typed.
    Refused(Refusal),
}

/// A queued hand-off; its ticket and lease name the same acquisition turn.
#[derive(Debug, PartialEq, Eq)]
pub struct Grant {
    /// The waiting turn receiving capacity.
    pub ticket: Ticket,
    /// Its single capacity assignment.
    pub lease: Lease,
}

/// One drain result; no feasible waiter remains parked when this step completes.
#[derive(Debug, PartialEq, Eq)]
pub struct Step {
    /// All feasible hand-offs, in fair order.
    pub grants: Vec<Grant>,
    /// Expired turns and their typed terminal refusals.
    pub expired: Vec<(Ticket, Refusal)>,
    /// Earliest eligibility change requiring the adapter's single pool timer.
    pub next_wake: Option<Tick>,
}

/// Closed reasons for waiting; every duration is attributed to an actual limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitCause {
    /// Pool concurrency is full.
    PoolFull,
    /// Family-lane concurrency is full.
    LaneFull,
    /// The lane's request pacing binds.
    LaneRpm,
    /// The account's burst window binds.
    AccountBurst,
    /// The provider governor binds.
    Governor,
    /// An account or family cooldown is active.
    Cooldown,
    /// Soft affinity has not reached its yield time.
    AffinityYield,
    /// The configured or adaptive paid bank is full.
    PaidBankFull,
    /// The authoritative person's cap binds.
    PersonCap,
    /// The authoritative team's budget binds.
    TeamBudget,
}

/// A content-free terminal admission answer; capacity maps to 503 on the native port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The true reason no lease was granted.
    pub reason: RefusalReason,
    /// Each observed wait cause and its duration.
    pub waits: WaitTrace,
}

/// Closed admission reasons; classic wire status mapping stays in its adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// The port's existing capacity vocabulary, with no new authority type.
    Capacity {
        /// The authoritative limit category.
        cause: CapacityCause,
        /// Whose limit binds.
        scope: CapacityScope,
        /// A known retry delay; absence means unknown, not zero.
        retry_after_ms: Option<u64>,
    },
    /// The original deadline elapsed without a grant.
    Deadline,
    /// The caller cancelled before a grant was claimed.
    Cancelled,
    /// No account satisfies the request's restrictions.
    NoEligibleAccount,
}

/// Release facts affect capacity only; unknown usage never implies a refund.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseOutcome {
    /// The upstream completed successfully.
    Success,
    /// The attempt failed before completion.
    Failed,
    /// The client or driver cancelled the attempt.
    Cancelled,
    /// The provider outcome cannot be established.
    Unknown,
}

/// Provider observations contain no headers, bodies, or credential values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamSignal {
    /// A successful attempt can update adaptive capacity.
    Success,
    /// A provider limit binds until the supplied time, if known.
    RateLimited {
        /// Known retry time in the owner clock domain.
        until: Option<Tick>,
    },
    /// A cooldown restricts eligibility until the supplied time.
    Cooldown {
        /// Time at which this cooldown stops restricting eligibility.
        until: Tick,
    },
    /// An observed recovery permits eligibility to be evaluated again.
    Recovered,
}

/// The pool's bounds; live leases plus parked tickets never exceed their sum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolRow {
    max_in_flight: usize,
    queue_capacity: usize,
}

impl PoolRow {
    /// Validate the combined bound before any capacity can be assigned (INV-13).
    pub fn new(max_in_flight: usize, queue_capacity: usize) -> Option<Self> {
        max_in_flight.checked_add(queue_capacity)?;
        Some(Self {
            max_in_flight,
            queue_capacity,
        })
    }

    /// The live-lease ceiling; zero closes admission without inventing capacity.
    pub fn max_in_flight(self) -> usize {
        self.max_in_flight
    }

    /// The additional outstanding-request budget, excluding the live-lease ceiling.
    pub fn queue_capacity(self) -> usize {
        self.queue_capacity
    }

    fn bound(self) -> usize {
        self.max_in_flight + self.queue_capacity
    }
}

/// One acquisition's answer and all older transitions, with no hidden hand-offs.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct Acquisition {
    /// Exactly one result for the new request.
    pub decision: Decision,
    /// Older grants and expirations that the adapter must deliver exactly once.
    pub step: Step,
}

/// One pool's metadata-only authority for queue order and live leases (INV-10/13).
///
/// Every mutation drains feasible waiters (INV-14). The adapter delivers each
/// returned grant once. If delivery fails, it cancels that grant's ticket or
/// releases its lease. Cancellation must never target a claimed lease.
/// `Step` replaces the design sketch's grant-only vectors to retain expirations.
/// `Acquisition` similarly retains older grants when time advances on acquire.
#[derive(Debug)]
pub struct AdmissionCore {
    pool: PoolRow,
    scope: CapacityScope,
    view: Arc<AccountsView>,
    queue: FairQueue,
    leases: BTreeMap<LeaseId, Ticket>,
    sequence: u64,
}

impl AdmissionCore {
    /// Start an empty pool; the supplied view contains references, never secrets.
    pub fn new(pool: PoolRow, scope: CapacityScope, view: Arc<AccountsView>) -> Self {
        Self {
            pool,
            scope,
            view,
            queue: FairQueue::default(),
            leases: BTreeMap::new(),
            sequence: 0,
        }
    }

    /// Join fair order after draining older opportunities; class gives no priority.
    ///
    /// The caller supplies monotonic ticks from one epoch. Exhausted IDs panic
    /// before reuse; an adapter must replace the owner before `u64::MAX` turns.
    pub fn acquire(&mut self, now: Tick, request: AcquireRequest) -> Acquisition {
        let mut step = self.tick(now);
        let decision = if request.deadline <= now {
            Decision::Refused(refusal(RefusalReason::Deadline))
        } else if self.leases.len() + self.queue.len() >= self.pool.bound() {
            Decision::Refused(refusal(RefusalReason::Capacity {
                cause: CapacityCause::Concurrency,
                scope: self.scope,
                retry_after_ms: None,
            }))
        } else {
            self.sequence = self.sequence.checked_add(1).expect("owner IDs exhausted");
            let ticket = Ticket(self.sequence);
            self.queue.push(Waiting { ticket, request });
            let mut drained = self.tick(now);
            let decision = match drained.grants.iter().position(|g| g.ticket == ticket) {
                Some(index) => Decision::Granted(drained.grants.remove(index).lease),
                None => Decision::Parked(ticket),
            };
            step.grants.extend(drained.grants);
            step.expired.extend(drained.expired);
            step.next_wake = drained.next_wake;
            decision
        };
        Acquisition { decision, step }
    }

    /// Remove a parked or unclaimed turn once, then return every feasible hand-off.
    #[must_use]
    pub fn cancel(&mut self, now: Tick, ticket: Ticket) -> Step {
        self.queue.remove(ticket);
        // Ticket and lease IDs share one non-reusing sequence. This reconciles
        // cancellation after a grant was produced but before delivery succeeded.
        self.leases.remove(&LeaseId(ticket.0));
        self.tick(now)
    }

    /// Release a live lease once; a duplicate or unknown ID cannot free capacity.
    /// Outcomes never authorize refunds; money settlement remains outside this core.
    #[must_use]
    pub fn release(&mut self, now: Tick, lease: LeaseId, _outcome: LeaseOutcome) -> Step {
        self.leases.remove(&lease);
        let mut step = self.tick(now);
        let duplicate = step.grants.first().map(|grant| Grant {
            ticket: grant.ticket,
            lease: Lease {
                id: grant.lease.id,
                account: grant.lease.account.clone(),
                family: grant.lease.family.clone(),
                paid: grant.lease.paid,
                waits: grant.lease.waits.clone(),
            },
        });
        if let Some(duplicate) = duplicate {
            step.grants.push(duplicate);
        }
        step
    }

    /// Replace routing facts and drain all newly feasible grants in the same call.
    #[must_use]
    pub fn set_view(&mut self, now: Tick, view: Arc<AccountsView>) -> Step {
        self.view = view;
        self.tick(now)
    }

    /// Apply bounds only when existing commitments fit; either outcome drains waiters.
    #[must_use]
    pub fn set_pool(&mut self, now: Tick, pool: PoolRow) -> (bool, Step) {
        let accepted = self.leases.len() <= pool.max_in_flight
            && self.leases.len() + self.queue.len() <= pool.bound();
        if accepted {
            self.pool = pool;
        }
        (accepted, self.tick(now))
    }

    /// Expire deadlines first, then grant to a fixed point using only supplied time.
    #[must_use]
    pub fn tick(&mut self, now: Tick) -> Step {
        let expired: Vec<_> = self
            .queue
            .iter()
            .filter(|w| w.request.deadline <= now)
            .map(|w| w.ticket)
            .collect();
        for ticket in &expired {
            self.queue.remove(*ticket);
        }
        let mut grants = Vec::new();
        while self.leases.len() < self.pool.max_in_flight {
            let view = &self.view;
            let Some((waiting, account)) = self.queue.take(|r| select(view, now, r)) else {
                break;
            };
            let id = LeaseId(waiting.ticket.0);
            self.leases.insert(id, waiting.ticket);
            grants.push(Grant {
                ticket: waiting.ticket,
                lease: Lease {
                    id,
                    account,
                    family: waiting.request.family,
                    paid: false,
                    waits: WaitTrace::default(),
                },
            });
        }
        Step {
            grants,
            expired: expired
                .into_iter()
                .map(|ticket| (ticket, refusal(RefusalReason::Deadline)))
                .collect(),
            next_wake: self.next_wake(now),
        }
    }

    /// HV-TRR-37 atomically completes fair turns under the adapter's shared row lock.
    ///
    /// Use this entry point exclusively for a composed owner. `reserve` must
    /// return `Some` only after reserving every required row, and must leave no
    /// reservation on `None`. The caller releases those rows before passing a
    /// cancelled ticket or released lease. No callback runs for an expired turn.
    /// This function reads no clock and never invokes the pool-only selector.
    #[must_use]
    pub fn complete_feasible(
        &mut self,
        now: Tick,
        request: Option<AcquireRequest>,
        cancel: Option<Ticket>,
        release: Option<LeaseId>,
        view: Option<Arc<AccountsView>>,
        mut reserve: impl FnMut(Ticket, &AcquireRequest) -> Option<(AccountRef, bool)>,
    ) -> (Option<Decision>, Step) {
        if let Some(view) = view {
            self.view = view;
        }
        if let Some(ticket) = cancel {
            self.queue.remove(ticket);
            self.leases.remove(&LeaseId(ticket.0));
        }
        if let Some(lease) = release {
            self.leases.remove(&lease);
        }
        let expired: Vec<_> = self
            .queue
            .iter()
            .filter(|waiting| waiting.request.deadline <= now)
            .map(|waiting| waiting.ticket)
            .collect();
        for ticket in &expired {
            self.queue.remove(*ticket);
        }
        // Enqueue before draining: FairQueue retains older turns and skips only
        // infeasible turns. No row is reserved merely to enter the queue.
        let mut decision = request.map(|request| {
            if request.deadline <= now {
                return Decision::Refused(refusal(RefusalReason::Deadline));
            }
            if self.leases.len() + self.queue.len() >= self.pool.bound() {
                return Decision::Refused(refusal(RefusalReason::Capacity {
                    cause: CapacityCause::Concurrency,
                    scope: self.scope,
                    retry_after_ms: None,
                }));
            }
            let Some(sequence) = self.sequence.checked_add(1) else {
                return Decision::Refused(refusal(RefusalReason::Capacity {
                    cause: CapacityCause::Concurrency,
                    scope: self.scope,
                    retry_after_ms: None,
                }));
            };
            self.sequence = sequence;
            let ticket = Ticket(self.sequence);
            self.queue.push(Waiting { ticket, request });
            Decision::Parked(ticket)
        });
        let mut grants = Vec::new();
        while self.leases.len() < self.pool.max_in_flight {
            let selected = self.queue.iter().find_map(|waiting| {
                reserve(waiting.ticket, &waiting.request)
                    .map(|value| (&waiting.request as *const AcquireRequest, value))
            });
            let Some((selected, (account, paid))) = selected else {
                break;
            };
            // Pointer equality identifies the exact turn, including identical
            // request metadata from different principals. No pointer is dereferenced.
            let Some((waiting, ())) = self
                .queue
                .take(|request| std::ptr::eq(request, selected).then_some(()))
            else {
                break;
            };
            let id = LeaseId(waiting.ticket.0);
            self.leases.insert(id, waiting.ticket);
            let lease = Lease {
                id,
                account,
                family: waiting.request.family,
                paid,
                waits: WaitTrace::default(),
            };
            if decision == Some(Decision::Parked(waiting.ticket)) {
                decision = Some(Decision::Granted(lease));
            } else {
                grants.push(Grant {
                    ticket: waiting.ticket,
                    lease,
                });
            }
        }
        (
            decision,
            Step {
                grants,
                expired: expired
                    .into_iter()
                    .map(|ticket| (ticket, refusal(RefusalReason::Deadline)))
                    .collect(),
                next_wake: self.next_wake(now),
            },
        )
    }

    fn next_wake(&self, now: Tick) -> Option<Tick> {
        if self.queue.len() == 0 {
            return None;
        }
        self.queue
            .iter()
            .flat_map(|w| [w.request.deadline, w.request.eligibility.prefer_until])
            .chain(self.view.accounts.iter().flat_map(|a| {
                a.cooldown_until
                    .into_iter()
                    .chain(a.family_cooldowns.iter().map(|(_, until)| *until))
            }))
            .filter(|tick| *tick > now)
            .min()
    }
}

fn refusal(reason: RefusalReason) -> Refusal {
    Refusal {
        reason,
        waits: WaitTrace::default(),
    }
}

// Pool-only eligibility. Later row packages add their reservations to this
// selection transaction before the owner adapter can activate dispatch.
fn select(view: &AccountsView, now: Tick, request: &AcquireRequest) -> Option<AccountRef> {
    let eligible = |a: &&AccountView| {
        a.families.contains(&request.family)
            && a.cooldown_until.is_none_or(|until| until <= now)
            && !a
                .family_cooldowns
                .iter()
                .any(|(family, until)| *family == request.family && *until > now)
            && !request.eligibility.exclude.contains(&a.account)
            && request
                .eligibility
                .bound
                .as_ref()
                .is_none_or(|bound| *bound == a.account)
    };
    let preferred = request.eligibility.prefer.as_ref();
    if request.eligibility.bound.is_none() {
        if let Some(preferred) = preferred {
            let account = view
                .accounts
                .iter()
                .filter(eligible)
                .find(|a| a.account == *preferred);
            if account.is_some() || now < request.eligibility.prefer_until {
                return account.map(|a| a.account.clone());
            }
        }
    }
    view.accounts
        .iter()
        .find(eligible)
        .map(|a| a.account.clone())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap, VecDeque};

    use super::*;
    use crate::accounts::view::CredentialHandle;

    fn account(name: &str) -> AccountRef {
        AccountRef::new(name).unwrap()
    }

    fn family() -> ModelFamily {
        ModelFamily(Name::new("fixture").unwrap())
    }

    fn view(blocked: bool) -> Arc<AccountsView> {
        Arc::new(AccountsView {
            revision: u64::from(blocked),
            accounts: ["a", "b"]
                .into_iter()
                .map(|name| AccountView {
                    account: account(name),
                    credential: CredentialHandle(0),
                    families: Arc::from([family()]),
                    cooldown_until: (blocked && name == "a").then_some(Tick(u64::MAX)),
                    family_cooldowns: Arc::from([]),
                    quota_windows: Arc::from([]),
                })
                .collect(),
        })
    }

    fn core(limit: usize, queued: usize) -> AdmissionCore {
        AdmissionCore::new(
            PoolRow::new(limit, queued).unwrap(),
            CapacityScope::Person,
            view(false),
        )
    }

    fn request(key: u64) -> AcquireRequest {
        AcquireRequest {
            class: RequestClass::Main,
            fairness: FairnessKey(key),
            family: family(),
            eligibility: Eligibility {
                prefer: None,
                prefer_until: Tick(0),
                bound: None,
                exclude: Vec::new(),
                paid_allowed: false,
            },
            deadline: Tick(u64::MAX),
        }
    }

    fn parked(acquisition: Acquisition) -> Ticket {
        assert!(acquisition.step.grants.is_empty());
        match acquisition.decision {
            Decision::Parked(ticket) => ticket,
            other => panic!("expected parked, got {other:?}"),
        }
    }

    fn granted(acquisition: Acquisition) -> LeaseId {
        assert!(acquisition.step.grants.is_empty());
        match acquisition.decision {
            Decision::Granted(lease) => lease.id,
            other => panic!("expected granted, got {other:?}"),
        }
    }

    fn grant_tickets(step: &Step) -> Vec<Ticket> {
        step.grants.iter().map(|g| g.ticket).collect()
    }

    #[test]
    fn owner_sources_keep_the_pure_boundary() {
        let production = include_str!("core.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        for source in [production, include_str!("queue.rs")] {
            for forbidden in [
                "async fn",
                ".await",
                "SystemTime",
                "Instant::",
                "std::fs",
                "std::io",
                "std::net",
                "tokio::",
                "reqwest::",
            ] {
                assert!(!source.contains(forbidden), "effect in owner: {forbidden}");
            }
        }
    }

    #[test]
    fn skipped_waiter_is_detected() {
        let mut owner = core(1, 8);
        let held = granted(owner.acquire(Tick(0), request(0)));
        let first = parked(owner.acquire(Tick(0), request(1)));
        let second = parked(owner.acquire(Tick(0), request(2)));
        let step = owner.release(Tick(0), held, LeaseOutcome::Success);
        assert_eq!(grant_tickets(&step), vec![first]);
        assert_eq!(
            owner
                .queue
                .iter()
                .map(|w| w.ticket)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([second])
        );
    }

    #[test]
    fn double_release_is_detected() {
        let mut owner = core(2, 8);
        let first = granted(owner.acquire(Tick(0), request(0)));
        let second = granted(owner.acquire(Tick(0), request(1)));
        assert!(owner
            .release(Tick(0), first, LeaseOutcome::Unknown)
            .grants
            .is_empty());
        assert!(owner
            .release(Tick(0), first, LeaseOutcome::Success)
            .grants
            .is_empty());
        assert_eq!(
            owner.leases.keys().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([second])
        );
    }

    #[test]
    fn lost_grant_is_detected() {
        let mut owner = core(0, 8);
        let first = parked(owner.acquire(Tick(0), request(1)));
        let second = parked(owner.acquire(Tick(0), request(2)));
        let (accepted, step) = owner.set_pool(Tick(0), PoolRow::new(2, 8).unwrap());
        assert!(accepted);
        assert_eq!(grant_tickets(&step), vec![first, second]);
        assert_eq!(
            step.grants
                .iter()
                .map(|g| g.lease.id)
                .collect::<BTreeSet<_>>(),
            owner.leases.keys().copied().collect()
        );
    }

    #[test]
    fn ineligible_tickets_keep_their_key_and_age() {
        let mut owner = core(1, 8);
        let held = granted(owner.acquire(Tick(0), request(0)));
        let mut blocked = request(1);
        blocked.eligibility.bound = Some(account("missing"));
        let old = parked(owner.acquire(Tick(0), blocked));
        let same_key = parked(owner.acquire(Tick(0), request(1)));
        let other_key = parked(owner.acquire(Tick(0), request(2)));
        let step = owner.release(Tick(0), held, LeaseOutcome::Success);
        assert_eq!(grant_tickets(&step), vec![same_key]);
        let mut updated = (*view(false)).clone();
        let mut rows = updated.accounts.to_vec();
        rows[0].account = account("missing");
        updated.accounts = rows.into();
        assert!(owner.set_view(Tick(0), Arc::new(updated)).grants.is_empty());
        let step = owner.release(Tick(0), step.grants[0].lease.id, LeaseOutcome::Success);
        assert_eq!(grant_tickets(&step), vec![other_key]);
        let step = owner.release(Tick(0), step.grants[0].lease.id, LeaseOutcome::Success);
        assert_eq!(grant_tickets(&step), vec![old]);
    }

    #[test]
    fn skipped_key_stays_ahead_of_newcomers() {
        let mut owner = core(0, 8);
        let mut blocked = request(1);
        blocked.eligibility.bound = Some(account("a"));
        assert!(owner.set_view(Tick(0), view(true)).grants.is_empty());
        let old = parked(owner.acquire(Tick(0), blocked));
        let next = parked(owner.acquire(Tick(0), request(2)));
        let (_, step) = owner.set_pool(Tick(0), PoolRow::new(1, 8).unwrap());
        assert_eq!(grant_tickets(&step), vec![next]);
        let newcomer = parked(owner.acquire(Tick(0), request(3)));
        assert!(owner.set_view(Tick(0), view(false)).grants.is_empty());
        let step = owner.release(Tick(0), step.grants[0].lease.id, LeaseOutcome::Success);
        assert_eq!(grant_tickets(&step), vec![old]);
        let step = owner.cancel(Tick(0), old);
        assert_eq!(grant_tickets(&step), vec![newcomer]);
    }

    #[test]
    fn acquire_returns_older_grants_and_expirations() {
        let mut owner = core(2, 8);
        let mut sticky = request(1);
        sticky.eligibility.prefer = Some(account("missing"));
        sticky.eligibility.prefer_until = Tick(5);
        let old = parked(owner.acquire(Tick(0), sticky));
        let mut expired = request(2);
        expired.eligibility.bound = Some(account("missing"));
        expired.deadline = Tick(5);
        let expired = parked(owner.acquire(Tick(0), expired));
        let result = owner.acquire(Tick(5), request(3));
        assert_eq!(grant_tickets(&result.step), vec![old]);
        assert_eq!(
            result.step.expired,
            vec![(expired, refusal(RefusalReason::Deadline))]
        );
        assert!(matches!(result.decision, Decision::Granted(_)));
        assert_eq!(result.step.next_wake, None);
    }

    #[test]
    fn cancellation_of_an_unclaimed_grant_refills_once() {
        let mut owner = core(1, 8);
        let held = granted(owner.acquire(Tick(0), request(0)));
        let cancelled = parked(owner.acquire(Tick(0), request(1)));
        let next = parked(owner.acquire(Tick(0), request(2)));
        assert_eq!(
            grant_tickets(&owner.release(Tick(0), held, LeaseOutcome::Success)),
            vec![cancelled]
        );
        let step = owner.cancel(Tick(0), cancelled);
        assert_eq!(grant_tickets(&step), vec![next]);
        assert!(owner.cancel(Tick(0), cancelled).grants.is_empty());
        assert_eq!(
            owner.leases.keys().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([step.grants[0].lease.id])
        );
    }

    #[test]
    fn capacity_bound_and_limit_changes_preserve_commitments() {
        assert!(PoolRow::new(usize::MAX, 1).is_none());
        let mut owner = core(1, 1);
        let held = granted(owner.acquire(Tick(0), request(0)));
        let waiting = parked(owner.acquire(Tick(0), request(1)));
        let result = owner.acquire(Tick(0), request(2));
        assert_eq!(
            result.decision,
            Decision::Refused(refusal(RefusalReason::Capacity {
                cause: CapacityCause::Concurrency,
                scope: CapacityScope::Person,
                retry_after_ms: None,
            }))
        );
        assert!(!owner.set_pool(Tick(0), PoolRow::new(0, 1).unwrap()).0);
        assert_eq!(
            owner.leases.keys().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([held])
        );
        assert_eq!(
            owner
                .queue
                .iter()
                .map(|w| w.ticket)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([waiting])
        );
        assert_eq!(
            grant_tickets(&owner.release(Tick(0), held, LeaseOutcome::Success)),
            vec![waiting]
        );
    }

    #[test]
    fn complete_feasible_inv13_reserves_only_the_selected_fair_turn() {
        let mut owner = core(2, 4);
        let (first, _) =
            owner.complete_feasible(Tick(0), Some(request(1)), None, None, None, |_, _| None);
        let Some(Decision::Parked(first)) = first else {
            panic!("parked")
        };
        let (second, step) =
            owner.complete_feasible(Tick(0), Some(request(2)), None, None, None, |_, r| {
                (r.fairness == FairnessKey(2)).then(|| (account("b"), true))
            });
        assert!(step.grants.is_empty());
        let Some(Decision::Granted(second)) = second else {
            panic!("complete grant")
        };
        assert!(second.paid);
        let (_, step) =
            owner.complete_feasible(Tick(0), None, None, Some(second.id), None, |ticket, _| {
                assert_eq!(ticket, first);
                Some((account("a"), false))
            });
        assert_eq!(grant_tickets(&step), vec![first]);
        assert_eq!(
            owner.leases.keys().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([LeaseId(first.0)])
        );
    }

    // Legacy ClassBank from hypervibe PR 391, commit 4ff939b4687f84c37ad904adb52ebd0caf426b5b.
    // Retain the donor's MIT license (repository LICENSE). Only the channel
    // type and send-error wrapper change for this synchronous replay;
    // enqueue and handoff_with retain the donor algorithm. The unused remove
    // method is omitted. Receivers stay alive until the trace consumes them.
    struct Waiter<T = ()> {
        id: u64,
        tx: std::sync::mpsc::Sender<T>,
    }

    /// The pool's single per-trace round-robin parking bank.
    struct ClassBank<T = ()> {
        /// Round-robin order of trace keys that currently have waiters.
        rr: VecDeque<String>,
        waiters: HashMap<String, VecDeque<Waiter<T>>>,
    }

    impl<T> Default for ClassBank<T> {
        fn default() -> Self {
            Self {
                rr: VecDeque::new(),
                waiters: HashMap::new(),
            }
        }
    }

    impl<T> ClassBank<T> {
        fn enqueue(&mut self, trace: &str, waiter: Waiter<T>) {
            let queue = self.waiters.entry(trace.to_owned()).or_default();
            if queue.is_empty() && !self.rr.iter().any(|t| t == trace) {
                self.rr.push_back(trace.to_owned());
            }
            queue.push_back(waiter);
        }

        /// Hand the freed slot (carrying `payload`) to the next live waiter,
        /// round-robin across traces. Returns how many waiters were dequeued
        /// (dead ones included) and the payload back when no live waiter took
        /// it.
        fn handoff_with(&mut self, payload: T) -> (usize, Option<T>) {
            let mut payload = Some(payload);
            let mut dequeued = 0;
            while let Some(trace) = self.rr.pop_front() {
                let Some(queue) = self.waiters.get_mut(&trace) else {
                    continue;
                };
                // Skip dead waiters (timed out) within this trace without
                // counting them as service.
                let mut handed = false;
                while let Some(waiter) = queue.pop_front() {
                    dequeued += 1;
                    let _ticket = waiter.id;
                    match waiter
                        .tx
                        .send(payload.take().expect("payload carried until handed"))
                    {
                        Ok(()) => {
                            handed = true;
                            break;
                        }
                        Err(returned) => payload = Some(returned.0),
                    }
                }
                let empty = queue.is_empty();
                if empty {
                    self.waiters.remove(&trace);
                } else {
                    // Served (or drained dead waiters); rotate to the back.
                    self.rr.push_back(trace);
                }
                if handed {
                    return (dequeued, None);
                }
            }
            (dequeued, payload)
        }
    }

    fn compare_legacy(
        step: &Step,
        bank: &mut ClassBank,
        receivers: &mut BTreeMap<Ticket, std::sync::mpsc::Receiver<()>>,
    ) {
        let mut order = Vec::new();
        for _grant in &step.grants {
            assert!(bank.handoff_with(()).1.is_none());
            let ticket = receivers
                .iter()
                .find_map(|(ticket, rx)| rx.try_recv().ok().map(|()| *ticket))
                .unwrap();
            receivers.remove(&ticket);
            order.push(ticket);
        }
        assert_eq!(grant_tickets(step), order);
    }

    // Independent legacy bank replay: the trace below follows ClassBank at
    // 4ff939b4687f84c37ad904adb52ebd0caf426b5b (hypervibe PR 391).
    // A grant rotates its key. Recovery drains all slots, and failed delivery
    // returns the slot before another fair hand-off. No account constraints.
    #[test]
    fn repaired_legacy_pool_bank_trace_and_attribution_parity() {
        for classes in [
            [RequestClass::Main, RequestClass::Main, RequestClass::Main],
            [
                RequestClass::Title,
                RequestClass::Subagent,
                RequestClass::Compaction,
            ],
        ] {
            // The ingress hint has no field in AcquireRequest. Different
            // headers therefore produce the same typed admission events.
            {
                let mut bank = ClassBank::default();
                let mut receivers = BTreeMap::new();
                let mut owner = core(0, 16);
                let mut tickets = Vec::new();
                for (i, key) in [10, 10, 20, 30, 20, 10].into_iter().enumerate() {
                    let mut req = request(key);
                    req.class = classes[i % classes.len()];
                    let ticket = parked(owner.acquire(Tick(0), req));
                    let (tx, rx) = std::sync::mpsc::channel();
                    bank.enqueue(&key.to_string(), Waiter { id: ticket.0, tx });
                    receivers.insert(ticket, rx);
                    tickets.push(ticket);
                }
                let (_, step) = owner.set_pool(Tick(0), PoolRow::new(2, 16).unwrap());
                assert_eq!(grant_tickets(&step), vec![tickets[0], tickets[2]]);
                compare_legacy(&step, &mut bank, &mut receivers);
                // PR 391: recovery fills free slots without a running releaser.
                let step = owner.cancel(Tick(0), tickets[0]);
                assert_eq!(grant_tickets(&step), vec![tickets[3]]);
                compare_legacy(&step, &mut bank, &mut receivers);
                let newcomer = parked(owner.acquire(Tick(0), request(40)));
                let (tx, rx) = std::sync::mpsc::channel();
                bank.enqueue("40", Waiter { id: newcomer.0, tx });
                receivers.insert(newcomer, rx);
                let step = owner.release(Tick(0), LeaseId(tickets[2].0), LeaseOutcome::Success);
                assert_eq!(grant_tickets(&step), vec![tickets[1]]);
                compare_legacy(&step, &mut bank, &mut receivers);
                let (_, step) = owner.set_pool(Tick(0), PoolRow::new(6, 16).unwrap());
                assert_eq!(grant_tickets(&step), vec![tickets[4], newcomer, tickets[5]]);
                compare_legacy(&step, &mut bank, &mut receivers);
                assert_eq!(
                    owner.leases.values().copied().collect::<BTreeSet<_>>(),
                    BTreeSet::from([tickets[1], tickets[3], tickets[4], tickets[5], newcomer,])
                );
            }
        }
    }

    // Reference scheduler uses numerical service ranks and a flat ticket map,
    // independent of the implementation's deque of key-local queues.
    struct Reference {
        waiting: BTreeMap<Ticket, AcquireRequest>,
        ranks: BTreeMap<FairnessKey, u64>,
        last_rank: u64,
        live: BTreeSet<LeaseId>,
        sequence: u64,
        limit: usize,
        bound: usize,
        blocked: bool,
    }

    impl Reference {
        fn choose(&self, now: Tick, r: &AcquireRequest) -> Option<AccountRef> {
            let mut candidates = vec![account("a"), account("b")];
            candidates.retain(|a| {
                !(self.blocked && *a == account("a"))
                    && !r.eligibility.exclude.contains(a)
                    && r.eligibility.bound.as_ref().is_none_or(|bound| bound == a)
            });
            if r.eligibility.bound.is_none() {
                if let Some(preferred) = &r.eligibility.prefer {
                    if candidates.contains(preferred) {
                        return Some(preferred.clone());
                    }
                    if now < r.eligibility.prefer_until {
                        return None;
                    }
                }
            }
            candidates.into_iter().next()
        }

        fn remove(&mut self, ticket: Ticket) {
            if let Some(r) = self.waiting.remove(&ticket) {
                if !self
                    .waiting
                    .values()
                    .any(|other| other.fairness == r.fairness)
                {
                    self.ranks.remove(&r.fairness);
                }
            }
        }

        fn drain(&mut self, now: Tick) -> (Vec<(Ticket, AccountRef)>, BTreeSet<Ticket>) {
            let expired: BTreeSet<_> = self
                .waiting
                .iter()
                .filter(|(_, r)| r.deadline <= now)
                .map(|(t, _)| *t)
                .collect();
            for ticket in &expired {
                self.remove(*ticket);
            }
            let mut grants = Vec::new();
            while self.live.len() < self.limit {
                let selected = self
                    .waiting
                    .iter()
                    .filter_map(|(ticket, r)| {
                        self.choose(now, r)
                            .map(|a| ((self.ranks[&r.fairness], *ticket), a, r.fairness))
                    })
                    .min_by_key(|(rank, _, _)| *rank);
                let Some(((_, ticket), account, key)) = selected else {
                    break;
                };
                self.remove(ticket);
                if self.ranks.contains_key(&key) {
                    self.last_rank += 1;
                    self.ranks.insert(key, self.last_rank);
                }
                self.live.insert(LeaseId(ticket.0));
                grants.push((ticket, account));
            }
            (grants, expired)
        }
    }

    fn compare_step(step: &Step, expected: (Vec<(Ticket, AccountRef)>, BTreeSet<Ticket>)) {
        assert_eq!(
            step.grants
                .iter()
                .map(|g| (g.ticket, g.lease.account.clone()))
                .collect::<Vec<_>>(),
            expected.0
        );
        assert_eq!(
            step.expired
                .iter()
                .map(|(t, _)| *t)
                .collect::<BTreeSet<_>>(),
            expected.1
        );
        for (ticket, refusal) in &step.expired {
            assert_eq!(refusal.reason, RefusalReason::Deadline, "{ticket:?}");
        }
    }

    #[test]
    fn seeded_simulation_inv03_inv13_inv14() {
        for seed in [1_u64, 391, 7948, 0xdead_beef] {
            let mut random = seed;
            let mut next = || {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                random
            };
            let mut owner = core(3, 9);
            let mut reference = Reference {
                waiting: BTreeMap::new(),
                ranks: BTreeMap::new(),
                last_rank: 0,
                live: BTreeSet::new(),
                sequence: 0,
                limit: 3,
                bound: 12,
                blocked: false,
            };
            let mut now = Tick(0);
            for event in 0..100_000 {
                let n = next();
                now.0 += n % 2;
                match n % 9 {
                    0..=3 => {
                        let mut req = request(next() % 8);
                        req.deadline = Tick(now.0 + next() % 24);
                        req.class = if next() % 2 == 0 {
                            RequestClass::Title
                        } else {
                            RequestClass::Main
                        };
                        match next() % 5 {
                            0 => req.eligibility.bound = Some(account("a")),
                            1 => req.eligibility.exclude = vec![account("a")],
                            2 => {
                                req.eligibility.prefer = Some(account("a"));
                                req.eligibility.prefer_until = Tick(now.0 + 5);
                            }
                            3 => req.eligibility.exclude = vec![account("a"), account("b")],
                            _ => {}
                        }
                        let mut expected = reference.drain(now);
                        let answer = owner.acquire(now, req.clone());
                        if req.deadline <= now
                            || reference.live.len() + reference.waiting.len() >= reference.bound
                        {
                            assert!(matches!(answer.decision, Decision::Refused(_)));
                        } else {
                            reference.sequence += 1;
                            let ticket = Ticket(reference.sequence);
                            reference.ranks.entry(req.fairness).or_insert_with(|| {
                                reference.last_rank += 1;
                                reference.last_rank
                            });
                            reference.waiting.insert(ticket, req);
                            let mut after = reference.drain(now);
                            if let Some(i) = after.0.iter().position(|(t, _)| *t == ticket) {
                                let (_, account) = after.0.remove(i);
                                match answer.decision {
                                    Decision::Granted(lease) => {
                                        assert_eq!(
                                            (lease.id, lease.account),
                                            (LeaseId(ticket.0), account)
                                        );
                                    }
                                    other => panic!("lost immediate grant: {other:?}"),
                                }
                            } else {
                                assert_eq!(answer.decision, Decision::Parked(ticket));
                            }
                            expected.0.extend(after.0);
                            expected.1.extend(after.1);
                        }
                        compare_step(&answer.step, expected);
                    }
                    4 => {
                        let id = reference
                            .live
                            .iter()
                            .nth((next() % 4) as usize)
                            .copied()
                            .unwrap_or(LeaseId(next() % (reference.sequence + 1)));
                        reference.live.remove(&id);
                        compare_step(
                            &owner.release(now, id, LeaseOutcome::Unknown),
                            reference.drain(now),
                        );
                    }
                    5 => {
                        let ticket = reference
                            .waiting
                            .keys()
                            .nth((next() % 4) as usize)
                            .copied()
                            .unwrap_or(Ticket(next() % (reference.sequence + 1)));
                        reference.remove(ticket);
                        reference.live.remove(&LeaseId(ticket.0));
                        compare_step(&owner.cancel(now, ticket), reference.drain(now));
                    }
                    6 => {
                        reference.blocked = !reference.blocked;
                        compare_step(
                            &owner.set_view(now, view(reference.blocked)),
                            reference.drain(now),
                        );
                    }
                    7 => {
                        let limit = (next() % 6) as usize;
                        let expected = reference.live.len() <= limit
                            && reference.live.len() + reference.waiting.len() <= limit + 9;
                        if expected {
                            reference.limit = limit;
                            reference.bound = limit + 9;
                        }
                        let (accepted, step) = owner.set_pool(now, PoolRow::new(limit, 9).unwrap());
                        assert_eq!(accepted, expected);
                        compare_step(&step, reference.drain(now));
                    }
                    _ => compare_step(&owner.tick(now), reference.drain(now)),
                }
                assert_eq!(
                    owner.leases.keys().copied().collect::<BTreeSet<_>>(),
                    reference.live,
                    "seed {seed}, event {event}"
                );
                assert_eq!(
                    owner
                        .queue
                        .iter()
                        .map(|w| w.ticket)
                        .collect::<BTreeSet<_>>(),
                    reference.waiting.keys().copied().collect()
                );
                assert_eq!(
                    owner
                        .queue
                        .iter()
                        .map(|w| w.request.fairness)
                        .collect::<BTreeSet<_>>(),
                    reference.ranks.keys().copied().collect()
                );
                assert!(
                    owner.leases.len() <= reference.limit,
                    "INV-13 seed {seed}, event {event}"
                );
                assert!(owner.leases.len() + owner.queue.len() <= reference.bound);
                if reference.live.len() < reference.limit {
                    assert!(
                        reference
                            .waiting
                            .values()
                            .all(|r| reference.choose(now, r).is_none()),
                        "INV-14 seed {seed}, event {event}"
                    );
                }
            }
        }
    }
}
