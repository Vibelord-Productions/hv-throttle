//! Virtual-time timer state for the admission owner.
//!
//! The owner does not read a clock and does not sleep. The adapter passes a
//! [`Tick`] to the owner, arms one wake slot for each pool, and calls
//! [`TicketTimers::expire`] when that tick reaches the returned wake time.
//! Deadline expiry removes a ticket before it can be considered again. A
//! cancellation consumes the ticket's timer and reports the same ticket once.

use std::collections::{BTreeMap, BTreeSet};

use super::core::{Refusal, RefusalReason, Tick, Ticket, WaitCause};
use crate::admission::trace::WaitTrace;

/// An opaque pool identity used to keep one adapter timer per pool.
///
/// The invariant is that pool identities are ordered by their numeric value;
/// [`PoolTimers`] stores no duplicate identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolId(pub u64);

/// The timer state that the adapter owns for one pool.
///
/// The invariant is that `wake` is an absolute owner-clock tick. `None` means
/// that this pool has no timer armed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolTimer {
    /// The pool that owns this one timer slot.
    pub pool: PoolId,
    /// The next wake requested by the owner, if any.
    pub wake: Option<Tick>,
}

/// A deterministic set of one-shot wake slots, one for each pool.
///
/// The invariant is that the key set is unique and sorted, and every pool has
/// at most one armed wake. This value contains no timer handle or runtime task.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolTimers {
    wakes: BTreeMap<PoolId, Option<Tick>>,
}

impl PoolTimers {
    /// Creates one disarmed timer slot for each distinct pool identity.
    pub fn new<I>(pools: I) -> Self
    where
        I: IntoIterator<Item = PoolId>,
    {
        Self {
            wakes: pools.into_iter().map(|pool| (pool, None)).collect(),
        }
    }

    /// Returns the sorted pool key set, which is the adapter's timer set.
    pub fn pool_keys(&self) -> Vec<PoolId> {
        self.wakes.keys().copied().collect()
    }

    /// Returns the timer state for one registered pool.
    pub fn timer(&self, pool: PoolId) -> Option<PoolTimer> {
        self.wakes.get(&pool).map(|wake| PoolTimer {
            pool,
            wake: *wake,
        })
    }

    /// Arms or disarms the single timer slot for `pool`.
    ///
    /// The return value is `false` when the pool is not registered. A caller
    /// must register all adapter pools before it starts dispatching requests.
    pub fn set_wake(&mut self, pool: PoolId, wake: Option<Tick>) -> bool {
        match self.wakes.get_mut(&pool) {
            Some(slot) => {
                *slot = wake;
                true
            }
            None => false,
        }
    }

    /// Returns all pools whose armed wake is due at `now`, in key order.
    pub fn due(&self, now: Tick) -> Vec<PoolId> {
        self.wakes
            .iter()
            .filter_map(|(pool, wake)| (*wake <= Some(now)).then_some(*pool))
            .collect()
    }

    /// Returns the earliest armed wake across all pools.
    pub fn next_wake(&self) -> Option<Tick> {
        self.wakes.values().filter_map(|wake| *wake).min()
    }
}

/// A queued ticket deadline and the wait evidence collected before expiry.
///
/// The invariant is that `at` is absolute in the owner's [`Tick`] domain and
/// `waits` contains no credential, prompt, or response data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deadline {
    /// The ticket that must be removed when the deadline is reached.
    pub ticket: Ticket,
    /// The inclusive expiry tick.
    pub at: Tick,
    /// The causes observed while this ticket waited.
    pub waits: WaitTrace,
}

/// One ticket that expired during a virtual-time tick.
///
/// The invariant is that `refusal.reason` is always [`RefusalReason::Deadline`]
/// and that the longest observed wait cause is retained for diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiredTicket {
    /// The expired ticket, retained as the owner-local identity.
    pub ticket: Ticket,
    /// The typed refusal returned to the waiting caller.
    pub refusal: Refusal,
    /// The cause with the greatest recorded wait duration, if one was seen.
    pub longest_cause: Option<WaitCause>,
}

impl ExpiredTicket {
    /// Returns the longest observed cause without exposing request content.
    pub fn longest_wait_cause(&self) -> Option<WaitCause> {
        self.longest_cause
    }
}

/// Virtual-time deadline state for tickets waiting in one owner.
///
/// The invariant is that each ticket has at most one deadline. Expiry uses
/// `now >= at`, removes each expired ticket before returning it, and therefore
/// cannot emit the same deadline twice.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TicketTimers {
    deadlines: BTreeMap<Ticket, Deadline>,
    cancellations: BTreeSet<Ticket>,
}

impl TicketTimers {
    /// Creates an empty deadline and cancellation set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Arms a ticket deadline and returns the previous deadline, if any.
    pub fn arm(&mut self, ticket: Ticket, at: Tick, waits: WaitTrace) -> Option<Deadline> {
        self.deadlines.insert(
            ticket,
            Deadline {
                ticket,
                at,
                waits,
            },
        )
    }

    /// Cancels a ticket once and removes its pending deadline.
    ///
    /// The returned boolean is `false` when the ticket was not armed. A second
    /// cancellation therefore cannot return the ticket's place twice.
    pub fn cancel(&mut self, ticket: Ticket) -> bool {
        let had_deadline = self.deadlines.remove(&ticket).is_some();
        had_deadline && self.cancellations.insert(ticket)
    }

    /// Returns and consumes sorted cancellations exactly once.
    pub fn take_cancellations(&mut self) -> Vec<Ticket> {
        std::mem::take(&mut self.cancellations)
            .into_iter()
            .collect()
    }

    /// Expires every deadline at or before `now` and returns typed refusals.
    pub fn expire(&mut self, now: Tick) -> Vec<ExpiredTicket> {
        let expired: Vec<Deadline> = self
            .deadlines
            .values()
            .filter(|deadline| deadline.at <= now)
            .cloned()
            .collect();

        expired
            .into_iter()
            .filter_map(|deadline| {
                self.deadlines.remove(&deadline.ticket)?;
                let longest_cause = longest_cause(&deadline.waits);
                Some(ExpiredTicket {
                    ticket: deadline.ticket,
                    refusal: Refusal {
                        reason: RefusalReason::Deadline,
                        waits: deadline.waits,
                    },
                    longest_cause,
                })
            })
            .collect()
    }

    /// Returns the earliest armed ticket deadline.
    pub fn next_wake(&self) -> Option<Tick> {
        self.deadlines.values().map(|deadline| deadline.at).min()
    }
}

fn longest_cause(waits: &WaitTrace) -> Option<WaitCause> {
    waits
        .causes
        .iter()
        .max_by_key(|duration| duration.duration_ms)
        .map(|duration| duration.cause)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::trace::WaitDuration;

    fn waits() -> WaitTrace {
        WaitTrace {
            causes: vec![
                WaitDuration {
                    cause: WaitCause::LaneFull,
                    duration_ms: 11,
                },
                WaitDuration {
                    cause: WaitCause::PoolFull,
                    duration_ms: 29,
                },
            ],
        }
    }

    #[test]
    fn virtual_ticks_drive_expiry_without_sleep() {
        let mut timers = TicketTimers::new();
        timers.arm(Ticket(7), Tick(50), waits());

        assert!(timers.expire(Tick(49)).is_empty());
        let expired = timers.expire(Tick(50));
        assert_eq!(
            expired.iter().map(|item| item.ticket).collect::<Vec<_>>(),
            [Ticket(7)]
        );
        assert_eq!(expired[0].longest_wait_cause(), Some(WaitCause::PoolFull));
        assert!(matches!(
            expired[0].refusal.reason,
            RefusalReason::Deadline
        ));
        assert!(timers.expire(Tick(51)).is_empty());
    }

    #[test]
    fn adapter_keeps_one_timer_for_each_sorted_pool_key() {
        let mut timers = PoolTimers::new([PoolId(3), PoolId(1), PoolId(3), PoolId(2)]);
        assert_eq!(timers.pool_keys(), [PoolId(1), PoolId(2), PoolId(3)]);

        assert!(timers.set_wake(PoolId(1), Some(Tick(20))));
        assert!(timers.set_wake(PoolId(2), Some(Tick(10))));
        assert_eq!(timers.due(Tick(10)), [PoolId(2)]);
        assert_eq!(timers.next_wake(), Some(Tick(10)));
        assert_eq!(
            timers.timer(PoolId(1)),
            Some(PoolTimer {
                pool: PoolId(1),
                wake: Some(Tick(20)),
            })
        );
    }

    #[test]
    fn cancelled_ticket_returns_its_place_exactly_once() {
        let mut timers = TicketTimers::new();
        timers.arm(Ticket(9), Tick(100), waits());

        assert!(timers.cancel(Ticket(9)));
        assert!(!timers.cancel(Ticket(9)));
        assert_eq!(timers.take_cancellations(), [Ticket(9)]);
        assert!(timers.take_cancellations().is_empty());
        assert!(timers.expire(Tick(100)).is_empty());
    }

    #[test]
    fn inv_14_due_timer_identifies_an_eligible_waiter() {
        let mut timers = PoolTimers::new([PoolId(4)]);
        assert!(timers.set_wake(PoolId(4), Some(Tick(12))));

        // A timer wake is the observable event that lets the adapter ask the
        // owner to drain a waiter that is eligible at this virtual tick.
        assert_eq!(timers.due(Tick(12)), [PoolId(4)]);
    }
}
