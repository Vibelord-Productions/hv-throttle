//! Per-account rolling capacity-refusal aggregate (ephemeral, process lifetime).
//!
//! A time-wheel of 1-minute buckets per ACCOUNT — the same shape as
//! [`crate::throughput::Ring`], but keyed by account name and holding only
//! `{ reqs, refusals }`. It lets the flag detector compute an account's recent
//! capacity-refusal rate and compare it to the fleet's, so a genuinely-flagged
//! account (fails far more than its siblings, with quota headroom) can be told
//! apart from a fleet-wide provider incident (everyone fails at once).
//!
//! A `refusal` is a Codex `server_overloaded` / `server_error` / at-capacity
//! terminal, whether or not Throttle absorbed it with a retry — the flag is a
//! property of the account, not of the client-visible outcome. `reqs` counts
//! every attempt (successes and refusals), so `refusals / reqs` is the rate.
//!
//! Purely diagnostic and a routing input; never persisted. Recording never
//! allocates per event: a slot whose `ts` doesn't match the current minute is
//! reset in place before use.
use std::collections::HashMap;

pub const BUCKET_SECS: u64 = 60;
/// 2 hours of minutes — comfortably covers the flag window with headroom.
pub const RING_BUCKETS: usize = 120;

/// One minute of `{ attempts, refusals }` for a single account.
#[derive(Debug, Clone, Default)]
struct Bucket {
    /// Bucket start, epoch seconds, minute aligned; 0 = empty slot.
    ts: u64,
    /// Total Codex attempts against this account in the minute (successes + refusals).
    reqs: u64,
    /// Capacity/overload/server_error refusals in the minute.
    refusals: u64,
}

/// Fixed ring of minute buckets indexed by `minute % RING_BUCKETS`.
struct Ring {
    buckets: Vec<Bucket>,
}

impl Ring {
    fn new() -> Self {
        Self {
            buckets: vec![Bucket::default(); RING_BUCKETS],
        }
    }

    /// The bucket for `now_secs`, resetting the slot in place if it still holds
    /// data from a previous ring cycle (or is empty).
    fn bucket_mut(&mut self, now_secs: u64) -> &mut Bucket {
        let minute = now_secs / BUCKET_SECS;
        let ts = minute * BUCKET_SECS;
        let idx = (minute % RING_BUCKETS as u64) as usize;
        let bucket = &mut self.buckets[idx];
        if bucket.ts != ts {
            *bucket = Bucket {
                ts,
                ..Bucket::default()
            };
        }
        bucket
    }

    /// `(reqs, refusals)` summed over buckets whose start lies inside
    /// `[now - window, now]`.
    fn window(&self, now_secs: u64, window_secs: u64) -> (u64, u64) {
        let cutoff = now_secs.saturating_sub(window_secs);
        let mut reqs = 0u64;
        let mut refusals = 0u64;
        for b in &self.buckets {
            if b.ts != 0 && b.ts >= cutoff && b.ts <= now_secs {
                reqs = reqs.saturating_add(b.reqs);
                refusals = refusals.saturating_add(b.refusals);
            }
        }
        (reqs, refusals)
    }
}

/// Per-account rolling refusal rings. Wrapped in a `Mutex` by `StateStore`.
#[derive(Default)]
pub struct AccountRefusalStore {
    accounts: HashMap<String, Ring>,
}

impl AccountRefusalStore {
    pub fn new() -> Self {
        Self {
            accounts: HashMap::new(),
        }
    }

    fn now_secs() -> u64 {
        crate::state::now_ms_pub() / 1_000
    }

    fn ring_mut(&mut self, account: &str) -> &mut Ring {
        self.accounts
            .entry(account.to_owned())
            .or_insert_with(Ring::new)
    }

    /// One Codex attempt that was NOT a capacity refusal (a success, or any
    /// non-refusal terminal). Counts toward the rate denominator only.
    pub fn record_request(&mut self, account: &str) {
        self.record_request_at(account, Self::now_secs());
    }

    pub fn record_request_at(&mut self, account: &str, now_secs: u64) {
        let b = self.ring_mut(account).bucket_mut(now_secs);
        b.reqs = b.reqs.saturating_add(1);
    }

    /// One capacity/overload/server_error refusal. Counts as both an attempt
    /// and a refusal.
    pub fn record_refusal(&mut self, account: &str) {
        self.record_refusal_at(account, Self::now_secs());
    }

    pub fn record_refusal_at(&mut self, account: &str, now_secs: u64) {
        let b = self.ring_mut(account).bucket_mut(now_secs);
        b.reqs = b.reqs.saturating_add(1);
        b.refusals = b.refusals.saturating_add(1);
    }

    /// `(reqs, refusals)` for one account over the trailing `window_secs`.
    pub fn window(&self, account: &str, window_secs: u64) -> (u64, u64) {
        self.window_at(account, window_secs, Self::now_secs())
    }

    pub fn window_at(&self, account: &str, window_secs: u64, now_secs: u64) -> (u64, u64) {
        self.accounts
            .get(account)
            .map(|r| r.window(now_secs, window_secs))
            .unwrap_or((0, 0))
    }

    /// `(reqs, refusals)` summed across every account over the window — the
    /// fleet baseline the relative flag rule compares against.
    pub fn fleet_window_at(&self, window_secs: u64, now_secs: u64) -> (u64, u64) {
        let mut reqs = 0u64;
        let mut refusals = 0u64;
        for ring in self.accounts.values() {
            let (q, f) = ring.window(now_secs, window_secs);
            reqs = reqs.saturating_add(q);
            refusals = refusals.saturating_add(f);
        }
        (reqs, refusals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Minute-aligned epoch base far from zero (ts == 0 is the empty sentinel).
    const T0: u64 = 1_789_000_000 / 60 * 60;

    #[test]
    fn window_counts_requests_and_refusals_for_one_account() {
        let mut s = AccountRefusalStore::new();
        for _ in 0..7 {
            s.record_request_at("a", T0);
        }
        for _ in 0..3 {
            s.record_refusal_at("a", T0 + 60);
        }
        // 7 plain + 3 refusals (each also an attempt) = 10 reqs, 3 refusals.
        assert_eq!(s.window_at("a", 3600, T0 + 120), (10, 3));
        // A different account is independent.
        assert_eq!(s.window_at("b", 3600, T0 + 120), (0, 0));
    }

    #[test]
    fn window_excludes_buckets_older_than_the_window() {
        let mut s = AccountRefusalStore::new();
        s.record_refusal_at("a", T0); // old
        s.record_request_at("a", T0 + 3600); // recent
                                             // 10-minute window at T0+3600 sees only the recent bucket.
        assert_eq!(s.window_at("a", 600, T0 + 3600), (1, 0));
        // An hour-plus window sees both.
        assert_eq!(s.window_at("a", 4000, T0 + 3600), (2, 1));
    }

    #[test]
    fn fleet_window_sums_across_accounts() {
        let mut s = AccountRefusalStore::new();
        s.record_request_at("a", T0);
        s.record_refusal_at("a", T0);
        s.record_request_at("b", T0);
        s.record_refusal_at("b", T0);
        s.record_refusal_at("b", T0);
        // a: (2,1)  b: (3,2)  fleet: (5,3)
        assert_eq!(s.window_at("a", 3600, T0 + 1), (2, 1));
        assert_eq!(s.window_at("b", 3600, T0 + 1), (3, 2));
        assert_eq!(s.fleet_window_at(3600, T0 + 1), (5, 3));
    }

    #[test]
    fn ring_is_bounded_and_resets_stale_slots_in_place() {
        let mut s = AccountRefusalStore::new();
        // Two timestamps a full ring apart map to the same slot; the older must
        // not leak into the newer window.
        s.record_refusal_at("a", T0);
        let one_cycle_later = T0 + (RING_BUCKETS as u64) * BUCKET_SECS;
        s.record_request_at("a", one_cycle_later);
        // At the later time, a short window sees only the fresh request.
        assert_eq!(s.window_at("a", 600, one_cycle_later), (1, 0));
        // Memory stays fixed regardless of how many minutes elapse.
        assert_eq!(s.accounts["a"].buckets.len(), RING_BUCKETS);
    }
}
