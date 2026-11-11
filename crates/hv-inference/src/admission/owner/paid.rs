//! The provider-capacity row for paid overflow admission.
//!
//! This row deliberately contains no price, money amount, credential, prompt,
//! response body, clock, or I/O. The money authority reserves and settles the
//! hard-cap liability outside this module. The row only joins one configured
//! bank slot with one adaptive permit and hands that pair to the caller.

use std::collections::{BTreeMap, VecDeque};

/// One paid-bank configuration.
///
/// `configured_limit` is the operator limit. `adaptive_limit` is the current
/// learned permit limit and is always clamped to `adaptive_ceiling`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaidBankConfig {
    /// Maximum number of paid leases allowed by configuration.
    pub configured_limit: u32,
    /// Initial adaptive permit limit.
    pub adaptive_limit: u32,
    /// Upper bound for adaptive recovery.
    pub adaptive_ceiling: u32,
}

impl PaidBankConfig {
    /// Creates a configuration with positive limits and a consistent ceiling.
    pub fn new(configured_limit: u32, adaptive_limit: u32, adaptive_ceiling: u32) -> Self {
        let configured_limit = if configured_limit == 0 {
            1
        } else {
            configured_limit
        };
        let adaptive_ceiling = if adaptive_ceiling == 0 {
            1
        } else {
            adaptive_ceiling
        }
        .min(configured_limit);
        let adaptive_limit = if adaptive_limit == 0 {
            1
        } else {
            adaptive_limit
        }
        .min(adaptive_ceiling);
        Self {
            configured_limit,
            adaptive_limit,
            adaptive_ceiling,
        }
    }
}

impl Default for PaidBankConfig {
    fn default() -> Self {
        Self::new(16, 16, 16)
    }
}

/// A lease that owns both the configured-bank slot and the adaptive permit.
///
/// The two unit fields are intentionally visible for receipt and test
/// inspection. They are always one, and a lease can be released only once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PaidLease {
    /// Stable owner-local lease identity.
    pub id: u64,
    /// The configured bank slot held by this lease; always one.
    pub bank_slot: u8,
    /// The adaptive permit held by this lease; always one.
    pub adaptive_permit: u8,
}

/// A grant handed to the adapter for one queued ticket.
///
/// The adapter must either claim the grant or call [`PaidBank::abandon`].
/// Abandoning returns the pair of capacity units and continues draining.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaidGrant {
    /// The waiter that received the grant.
    pub ticket: u64,
    /// The paired configured and adaptive lease.
    pub lease: PaidLease,
}

/// A lease retired by a live configured-limit cut.
///
/// Retired leases are reported before new hand-offs so the caller can cancel
/// their provider work before it accepts another paid grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetiredLease {
    /// The lease removed from the active set.
    pub lease: PaidLease,
}

/// Results of one owner event after the queue reaches a fixed point.
///
/// `retired` always precedes `grants` in the caller's effect order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaidDrain {
    /// Excess leases removed by a configured-limit cut.
    pub retired: Vec<RetiredLease>,
    /// Feasible queued tickets handed off by this event.
    pub grants: Vec<PaidGrant>,
}

/// Pure paid-capacity owner with FIFO hand-off and adaptive recovery.
///
/// A call that changes capacity drains all currently feasible waiters before it
/// returns. The owner never polls, wakes all waiters, reads a clock, or names a
/// money amount. Queue order is supplied by the upstream fairness-key owner.
#[derive(Clone, Debug)]
pub struct PaidBank {
    configured_limit: u32,
    adaptive_limit: u32,
    adaptive_ceiling: u32,
    next_lease_id: u64,
    queued: VecDeque<u64>,
    active: BTreeMap<PaidLease, u64>,
}

impl PaidBank {
    /// Creates an empty paid bank from a bounded configuration.
    pub fn new(config: PaidBankConfig) -> Self {
        Self {
            configured_limit: config.configured_limit,
            adaptive_limit: config.adaptive_limit,
            adaptive_ceiling: config.adaptive_ceiling,
            next_lease_id: 1,
            queued: VecDeque::new(),
            active: BTreeMap::new(),
        }
    }

    /// Returns the configured limit, adaptive limit, and current active leases.
    pub fn limits(&self) -> (u32, u32, u32) {
        (
            self.configured_limit,
            self.adaptive_limit,
            self.active.len() as u32,
        )
    }

    /// Queues a ticket once and drains immediately when a paired slot is free.
    ///
    /// A duplicate ticket is ignored, so cancellation and hand-off races do
    /// not create a second grant for one request.
    pub fn enqueue(&mut self, ticket: u64) -> PaidDrain {
        if !self.queued.contains(&ticket) && !self.active.values().any(|active| *active == ticket) {
            self.queued.push_back(ticket);
        }
        self.drain()
    }

    /// Cancels a queued ticket and drains any capacity exposed by that event.
    pub fn cancel(&mut self, ticket: u64) -> PaidDrain {
        self.queued.retain(|queued| *queued != ticket);
        self.drain()
    }

    /// Releases a live lease exactly once, then hands capacity to queued work.
    pub fn release(&mut self, lease: PaidLease) -> PaidDrain {
        self.active.remove(&lease);
        self.drain()
    }

    /// Abandons an unclaimed hand-off and returns its paired capacity units.
    pub fn abandon(&mut self, grant: PaidGrant) -> PaidDrain {
        self.release(grant.lease)
    }

    /// Records an adaptive success and drains newly feasible waiters.
    pub fn adaptive_success(&mut self) -> PaidDrain {
        self.adaptive_limit = self
            .adaptive_limit
            .saturating_add(1)
            .min(self.adaptive_ceiling)
            .min(self.configured_limit);
        self.drain()
    }

    /// Recovers the adaptive limit by one permit without requiring traffic.
    pub fn adaptive_recovery(&mut self) -> PaidDrain {
        self.adaptive_success()
    }

    /// Applies a configured-limit change and drains all feasible waiters.
    ///
    /// A decrease retires excess leases before any hand-off resumes, preserving
    /// the live-cut ordering required by the owner contract.
    pub fn set_configured_limit(&mut self, configured_limit: u32) -> PaidDrain {
        let old_limit = self.configured_limit;
        self.configured_limit = configured_limit.max(1);
        self.adaptive_limit = self.adaptive_limit.min(self.adaptive_ceiling);
        let mut drain = PaidDrain::default();
        if self.configured_limit < old_limit {
            while self.active.len() > self.capacity_limit() {
                let Some(lease) = self.active.keys().next_back().copied() else {
                    break;
                };
                self.active.remove(&lease);
                drain.retired.push(RetiredLease { lease });
            }
        }
        drain.grants = self.drain().grants;
        drain
    }

    /// Returns all feasible queued grants after a view or timer event.
    pub fn drain_now(&mut self) -> PaidDrain {
        self.drain()
    }

    fn capacity_limit(&self) -> usize {
        self.configured_limit.min(self.adaptive_limit) as usize
    }

    fn drain(&mut self) -> PaidDrain {
        let mut drain = PaidDrain::default();
        while self.active.len() < self.capacity_limit() {
            let Some(ticket) = self.queued.pop_front() else {
                break;
            };
            let lease = PaidLease {
                id: self.next_lease_id,
                bank_slot: 1,
                adaptive_permit: 1,
            };
            self.next_lease_id = self.next_lease_id.saturating_add(1);
            self.active.insert(lease, ticket);
            drain.grants.push(PaidGrant { ticket, lease });
        }
        drain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bank(configured: u32, adaptive: u32, ceiling: u32) -> PaidBank {
        PaidBank::new(PaidBankConfig::new(configured, adaptive, ceiling))
    }

    #[test]
    fn recovery_refills_after_adaptive_limit_without_a_new_arrival() {
        let mut bank = bank(3, 1, 3);
        let first = bank.enqueue(10);
        assert_eq!(first.grants[0].ticket, 10);
        let queued = bank.enqueue(11);
        assert!(queued.grants.is_empty());
        let recovered = bank.adaptive_recovery();
        assert_eq!(recovered.grants[0].ticket, 11);
        assert_eq!(bank.limits(), (3, 2, 2));
    }

    #[test]
    fn cancellation_before_and_after_handoff_does_not_leak_capacity() {
        let mut bank = bank(1, 1, 1);
        let first = bank.enqueue(1).grants.remove(0);
        assert!(bank.enqueue(2).grants.is_empty());
        assert!(bank.cancel(2).grants.is_empty());
        assert!(bank.enqueue(3).grants.is_empty());
        let abandoned = bank.abandon(PaidGrant {
            ticket: 1,
            lease: first.lease,
        });
        assert_eq!(abandoned.grants[0].ticket, 3);
        let drained = bank.release(abandoned.grants[0].lease);
        assert!(drained.grants.is_empty());
        assert_eq!(bank.limits().2, 0);
    }

    #[test]
    fn a_cut_retires_excess_before_handoff() {
        let mut bank = bank(3, 3, 3);
        for ticket in [1, 2, 3] {
            let _ = bank.enqueue(ticket);
        }
        assert!(bank.enqueue(4).grants.is_empty());
        let cut = bank.set_configured_limit(1);
        assert_eq!(cut.retired.len(), 2);
        assert!(cut.grants.is_empty());
        assert_eq!(bank.limits(), (1, 3, 1));
    }

    #[test]
    fn every_grant_holds_both_capacity_units() {
        let mut bank = bank(2, 2, 2);
        let grants = bank.enqueue(7).grants;
        let lease = grants[0].lease;
        assert_eq!(lease.bank_slot, 1);
        assert_eq!(lease.adaptive_permit, 1);
    }

    #[test]
    fn queued_order_is_stable_across_fixed_point_drain() {
        let mut bank = bank(1, 1, 1);
        let first = bank.enqueue(40).grants.remove(0);
        let _ = bank.enqueue(20);
        let _ = bank.enqueue(30);
        let grants = bank.release(first.lease).grants;
        assert_eq!(
            grants.iter().map(|grant| grant.ticket).collect::<Vec<_>>(),
            [20]
        );
        let next = bank.release(grants[0].lease).grants;
        assert_eq!(next[0].ticket, 30);
    }
}
