//! Metadata passed across the future admission owner boundary.
//!
//! These declarations grant no capacity. The adapter remains responsible for
//! enforcing the documented invariants when the owner implementation arrives.

pub use hv_contracts::account_identity::AccountRef;
use hv_contracts::ident::Name;
pub use hv_contracts::model::RequestClass;
use hv_contracts::ports::inference::{CapacityCause, CapacityScope};

use crate::admission::trace::WaitTrace;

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
