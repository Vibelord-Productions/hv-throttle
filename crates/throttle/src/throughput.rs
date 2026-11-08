/// Ephemeral rolling throughput aggregate (NOT persisted; process lifetime).
///
/// A classic time-wheel: one fixed ring of 1-minute buckets per pool covering
/// 7 days. Recording never allocates per event — a slot whose `ts` doesn't
/// match the current minute is reset in place before use. All methods take
/// `&mut self`; the wrapping lock lives on `StateStore`.
use std::collections::HashMap;

pub const BUCKET_SECS: u64 = 60;
pub const RING_BUCKETS: usize = 10_080; // 7 days of minutes

/// One minute of aggregated traffic for a pool.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Bucket {
    /// Bucket start, epoch seconds, minute aligned; 0 = empty slot.
    pub ts: u64,
    pub sub_in: u64,
    pub sub_out: u64,
    /// Cache-read + cache-write PROMPT tokens on the subscription lane.
    ///
    /// Additive (`serde(default)`) and separate from `sub_in` because Anthropic
    /// reports `input_tokens` as the UNCACHED remainder only. Counting just
    /// `sub_in` understated Claude prompt volume by ~636x against Codex, whose
    /// `prompt_tokens` already covers the whole prompt — an apples-to-oranges
    /// comparison that made the busier pool look idle (DEF-137).
    #[serde(default)]
    pub sub_cache_in: u64,
    pub paid_in: u64,
    pub paid_out: u64,
    /// Cache-read + cache-write prompt tokens on the paid lane. See `sub_cache_in`.
    #[serde(default)]
    pub paid_cache_in: u64,
    pub reqs: u64,
    pub paid_reqs: u64,
    pub warm_paid_reqs: u64,
    pub attempts: u64,
    pub n429: u64,
    pub n5xx: u64,
    pub client_errors: u64,
    pub paid_usd: f64,
    #[serde(skip)]
    pub ttfb_hist: TtfbHist,
}

impl Bucket {
    /// Every token this bucket actually processed, both lanes and all four
    /// classes. This is the honest throughput denominator: `sub_in`/`paid_in`
    /// alone omit the cached prompt, which on Claude Code traffic IS the prompt.
    pub fn total_tokens(&self) -> u64 {
        self.sub_in
            .saturating_add(self.sub_cache_in)
            .saturating_add(self.sub_out)
            .saturating_add(self.paid_in)
            .saturating_add(self.paid_cache_in)
            .saturating_add(self.paid_out)
    }

    /// Prompt-side tokens across both lanes, cached and uncached.
    pub fn total_in(&self) -> u64 {
        self.sub_in
            .saturating_add(self.sub_cache_in)
            .saturating_add(self.paid_in)
            .saturating_add(self.paid_cache_in)
    }

    /// Completion tokens across both lanes.
    pub fn total_out(&self) -> u64 {
        self.sub_out.saturating_add(self.paid_out)
    }
}

/// Upper bounds (ms) for the first 13 TTFB histogram buckets; the 14th bucket
/// is the +inf catch-all.
const TTFB_BOUNDS_MS: [u64; 13] = [
    25, 50, 100, 200, 400, 700, 1000, 1500, 2500, 4000, 7000, 12_000, 20_000,
];

/// Fixed log-ish TTFB histogram. Bucket upper bounds in ms:
/// [25,50,100,200,400,700,1000,1500,2500,4000,7000,12000,20000,+inf].
#[derive(Debug, Clone, Copy, Default)]
pub struct TtfbHist(pub [u32; 14]);

impl TtfbHist {
    pub fn record(&mut self, ms: u64) {
        let idx = TTFB_BOUNDS_MS
            .iter()
            .position(|&bound| ms <= bound)
            .unwrap_or(13);
        self.0[idx] = self.0[idx].saturating_add(1);
    }

    pub fn merge(&mut self, o: &TtfbHist) {
        for (a, b) in self.0.iter_mut().zip(o.0.iter()) {
            *a = a.saturating_add(*b);
        }
    }

    /// Percentile (p in 0.0..=1.0) as a representative bucket bound in ms.
    /// The +inf overflow bucket is reported as 20_000 (i.e. "20s or more").
    /// Returns 0 when the histogram is empty.
    pub fn percentile(&self, p: f64) -> u64 {
        let total: u64 = self.0.iter().map(|&c| c as u64).sum();
        if total == 0 {
            return 0;
        }
        let p = p.clamp(0.0, 1.0);
        let target = ((p * total as f64).ceil() as u64).max(1);
        let mut cum = 0u64;
        for (i, &count) in self.0.iter().enumerate() {
            cum += count as u64;
            if cum >= target {
                return if i < TTFB_BOUNDS_MS.len() {
                    TTFB_BOUNDS_MS[i]
                } else {
                    // Overflow bucket: clamp the representative value to the
                    // last finite bound.
                    *TTFB_BOUNDS_MS.last().unwrap()
                };
            }
        }
        *TTFB_BOUNDS_MS.last().unwrap()
    }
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

    /// The bucket for `now_secs`, resetting the slot in place if it still
    /// holds data from a previous ring cycle (or is empty).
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

    /// Non-empty buckets whose start lies inside `[now - window, now]`,
    /// oldest first.
    fn window(&self, now_secs: u64, window_secs: u64) -> Vec<Bucket> {
        let cutoff = now_secs.saturating_sub(window_secs);
        let mut out: Vec<Bucket> = self
            .buckets
            .iter()
            .filter(|b| b.ts != 0 && b.ts >= cutoff && b.ts <= now_secs)
            .cloned()
            .collect();
        out.sort_by_key(|b| b.ts);
        out
    }
}

/// Per-pool rolling throughput rings.
pub struct ThroughputStore {
    pools: HashMap<String, Ring>,
}

impl Default for ThroughputStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ThroughputStore {
    pub fn new() -> Self {
        Self {
            pools: HashMap::new(),
        }
    }

    fn now_secs() -> u64 {
        crate::state::now_ms_pub() / 1_000
    }

    fn bucket_mut(&mut self, pool: &str, now_secs: u64) -> &mut Bucket {
        self.pools
            .entry(pool.to_owned())
            .or_insert_with(Ring::new)
            .bucket_mut(now_secs)
    }

    // --- token / request completion ---

    pub fn record_tokens(
        &mut self,
        pool: &str,
        paid: bool,
        warm: bool,
        spend: crate::pricing::TokenSpend,
        paid_usd: f64,
    ) {
        self.record_tokens_at(pool, paid, warm, spend, paid_usd, Self::now_secs());
    }

    /// Add paid spend for a dispatched attempt that never produced a normal
    /// completion record.  This deliberately does not increment `reqs`: the
    /// attempt counters already describe the dispatch, while this method keeps
    /// the rolling money total aligned with the conservative budget settlement.
    pub fn record_paid_spend(&mut self, pool: &str, paid_usd: f64) {
        if paid_usd.is_finite() && paid_usd > 0.0 {
            self.bucket_mut(pool, Self::now_secs()).paid_usd += paid_usd;
        }
    }

    /// Test seam with an injectable clock. A record with all-zero tokens but
    /// paid_usd > 0 (or even all-zero everything) still counts one request.
    #[allow(clippy::too_many_arguments)]
    pub fn record_tokens_at(
        &mut self,
        pool: &str,
        paid: bool,
        warm: bool,
        spend: crate::pricing::TokenSpend,
        paid_usd: f64,
        now_secs: u64,
    ) {
        let cache_in = spend
            .cache_read
            .saturating_add(spend.cache_creation_total());
        let b = self.bucket_mut(pool, now_secs);
        b.reqs = b.reqs.saturating_add(1);
        if paid {
            b.paid_reqs = b.paid_reqs.saturating_add(1);
            if warm {
                b.warm_paid_reqs = b.warm_paid_reqs.saturating_add(1);
            }
            b.paid_in = b.paid_in.saturating_add(spend.input);
            b.paid_cache_in = b.paid_cache_in.saturating_add(cache_in);
            b.paid_out = b.paid_out.saturating_add(spend.output);
        } else {
            b.sub_in = b.sub_in.saturating_add(spend.input);
            b.sub_cache_in = b.sub_cache_in.saturating_add(cache_in);
            b.sub_out = b.sub_out.saturating_add(spend.output);
        }
        if paid_usd.is_finite() && paid_usd > 0.0 {
            b.paid_usd += paid_usd;
        }
    }

    // --- error / attempt counters ---

    pub fn record_attempt(&mut self, pool: &str) {
        self.record_attempt_at(pool, Self::now_secs());
    }

    pub fn record_attempt_at(&mut self, pool: &str, now_secs: u64) {
        let b = self.bucket_mut(pool, now_secs);
        b.attempts = b.attempts.saturating_add(1);
    }

    pub fn record_429(&mut self, pool: &str) {
        self.record_429_at(pool, Self::now_secs());
    }

    pub fn record_429_at(&mut self, pool: &str, now_secs: u64) {
        let b = self.bucket_mut(pool, now_secs);
        b.n429 = b.n429.saturating_add(1);
    }

    pub fn record_5xx(&mut self, pool: &str) {
        self.record_5xx_at(pool, Self::now_secs());
    }

    pub fn record_5xx_at(&mut self, pool: &str, now_secs: u64) {
        let b = self.bucket_mut(pool, now_secs);
        b.n5xx = b.n5xx.saturating_add(1);
    }

    pub fn record_client_error(&mut self, pool: &str) {
        self.record_client_error_at(pool, Self::now_secs());
    }

    pub fn record_client_error_at(&mut self, pool: &str, now_secs: u64) {
        let b = self.bucket_mut(pool, now_secs);
        b.client_errors = b.client_errors.saturating_add(1);
    }

    pub fn record_ttfb(&mut self, pool: &str, ms: u64) {
        self.record_ttfb_at(pool, ms, Self::now_secs());
    }

    pub fn record_ttfb_at(&mut self, pool: &str, ms: u64, now_secs: u64) {
        let b = self.bucket_mut(pool, now_secs);
        b.ttfb_hist.record(ms);
    }

    // --- reads ---

    /// Non-empty buckets inside the window for a pool, oldest → newest.
    /// The caller must not assume density: all-zero minutes are absent.
    pub fn window(&self, pool: &str, window_secs: u64) -> Vec<Bucket> {
        self.window_at(pool, window_secs, Self::now_secs())
    }

    pub fn window_at(&self, pool: &str, window_secs: u64, now_secs: u64) -> Vec<Bucket> {
        match self.pools.get(pool) {
            Some(ring) => ring.window(now_secs, window_secs),
            None => Vec::new(),
        }
    }

    /// Merge a bucket slice into one totals bucket (ts = 0).
    pub fn totals(buckets: &[Bucket]) -> Bucket {
        let mut total = Bucket::default();
        for b in buckets {
            total.sub_in = total.sub_in.saturating_add(b.sub_in);
            total.sub_cache_in = total.sub_cache_in.saturating_add(b.sub_cache_in);
            total.sub_out = total.sub_out.saturating_add(b.sub_out);
            total.paid_in = total.paid_in.saturating_add(b.paid_in);
            total.paid_cache_in = total.paid_cache_in.saturating_add(b.paid_cache_in);
            total.paid_out = total.paid_out.saturating_add(b.paid_out);
            total.reqs = total.reqs.saturating_add(b.reqs);
            total.paid_reqs = total.paid_reqs.saturating_add(b.paid_reqs);
            total.warm_paid_reqs = total.warm_paid_reqs.saturating_add(b.warm_paid_reqs);
            total.attempts = total.attempts.saturating_add(b.attempts);
            total.n429 = total.n429.saturating_add(b.n429);
            total.n5xx = total.n5xx.saturating_add(b.n5xx);
            total.client_errors = total.client_errors.saturating_add(b.client_errors);
            total.paid_usd += b.paid_usd;
            total.ttfb_hist.merge(&b.ttfb_hist);
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Arbitrary epoch base, minute aligned, far from zero (ts == 0 is the
    // empty-slot sentinel).
    const T0: u64 = 1_784_011_200;

    #[test]
    fn ttfb_hist_records_into_correct_buckets() {
        let mut h = TtfbHist::default();
        h.record(0); // <= 25 → bucket 0
        h.record(25); // boundary is inclusive → bucket 0
        h.record(26); // → bucket 1
        h.record(1000); // → bucket 6
        h.record(20_000); // → bucket 12
        h.record(20_001); // overflow → bucket 13
        h.record(u64::MAX); // overflow → bucket 13
        assert_eq!(h.0[0], 2);
        assert_eq!(h.0[1], 1);
        assert_eq!(h.0[6], 1);
        assert_eq!(h.0[12], 1);
        assert_eq!(h.0[13], 2);
    }

    #[test]
    fn ttfb_percentile_empty_is_zero() {
        let h = TtfbHist::default();
        assert_eq!(h.percentile(0.5), 0);
        assert_eq!(h.percentile(0.95), 0);
    }

    #[test]
    fn ttfb_percentile_single_sample() {
        let mut h = TtfbHist::default();
        h.record(300); // bucket bound 400
        assert_eq!(h.percentile(0.5), 400);
        assert_eq!(h.percentile(0.95), 400);
        assert_eq!(h.percentile(0.0), 400);
    }

    #[test]
    fn ttfb_percentile_spread() {
        let mut h = TtfbHist::default();
        // 90 fast samples, 10 slow ones.
        for _ in 0..90 {
            h.record(40); // bound 50
        }
        for _ in 0..10 {
            h.record(5000); // bound 7000
        }
        assert_eq!(h.percentile(0.5), 50);
        assert_eq!(h.percentile(0.9), 50);
        assert_eq!(h.percentile(0.95), 7000);
        assert_eq!(h.percentile(1.0), 7000);
    }

    #[test]
    fn ttfb_percentile_overflow_bucket_clamps_to_last_bound() {
        let mut h = TtfbHist::default();
        h.record(60_000);
        assert_eq!(h.percentile(0.5), 20_000);
    }

    #[test]
    fn ttfb_merge_adds_counts() {
        let mut a = TtfbHist::default();
        let mut b = TtfbHist::default();
        a.record(10);
        b.record(10);
        b.record(30_000);
        a.merge(&b);
        assert_eq!(a.0[0], 2);
        assert_eq!(a.0[13], 1);
    }

    #[test]
    fn records_land_in_the_same_minute_bucket() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(100, 50),
            0.0,
            T0,
        );
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(10, 5),
            0.0,
            T0 + 59,
        );
        let buckets = store.window_at("claude", 3600, T0 + 59);
        assert_eq!(buckets.len(), 1);
        let b = &buckets[0];
        assert_eq!(b.ts, T0);
        assert_eq!(b.reqs, 2);
        assert_eq!(b.sub_in, 110);
        assert_eq!(b.sub_out, 55);
        assert_eq!(b.paid_in, 0);
    }

    #[test]
    fn bucket_rollover_creates_new_bucket_on_minute_boundary() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(1, 1),
            0.0,
            T0 + 59,
        );
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(2, 2),
            0.0,
            T0 + 60,
        );
        let buckets = store.window_at("claude", 3600, T0 + 60);
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].ts, T0);
        assert_eq!(buckets[1].ts, T0 + 60);
        assert_eq!(buckets[0].sub_in, 1);
        assert_eq!(buckets[1].sub_in, 2);
    }

    #[test]
    fn paid_and_warm_accounting() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "claude",
            true,
            false,
            crate::pricing::TokenSpend::uncached(100, 200),
            1.5,
            T0,
        );
        store.record_tokens_at(
            "claude",
            true,
            true,
            crate::pricing::TokenSpend::uncached(10, 20),
            0.5,
            T0,
        );
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(7, 3),
            0.0,
            T0,
        );
        let buckets = store.window_at("claude", 60, T0);
        assert_eq!(buckets.len(), 1);
        let b = &buckets[0];
        assert_eq!(b.reqs, 3);
        assert_eq!(b.paid_reqs, 2);
        assert_eq!(b.warm_paid_reqs, 1);
        assert_eq!(b.paid_in, 110);
        assert_eq!(b.paid_out, 220);
        assert_eq!(b.sub_in, 7);
        assert_eq!(b.sub_out, 3);
        assert!((b.paid_usd - 2.0).abs() < 1e-9);
    }

    #[test]
    fn zero_token_paid_record_still_counts_a_request() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "claude",
            true,
            false,
            crate::pricing::TokenSpend::uncached(0, 0),
            0.25,
            T0,
        );
        let buckets = store.window_at("claude", 60, T0);
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0].reqs, 1);
        assert_eq!(buckets[0].paid_reqs, 1);
        assert!((buckets[0].paid_usd - 0.25).abs() < 1e-9);
    }

    #[test]
    fn error_counters_accumulate() {
        let mut store = ThroughputStore::new();
        store.record_attempt_at("claude", T0);
        store.record_attempt_at("claude", T0);
        store.record_429_at("claude", T0);
        store.record_5xx_at("claude", T0);
        store.record_client_error_at("claude", T0);
        store.record_client_error_at("claude", T0);
        store.record_ttfb_at("claude", 500, T0);
        let buckets = store.window_at("claude", 60, T0);
        assert_eq!(buckets.len(), 1);
        let b = &buckets[0];
        assert_eq!(b.attempts, 2);
        assert_eq!(b.n429, 1);
        assert_eq!(b.n5xx, 1);
        assert_eq!(b.client_errors, 2);
        assert_eq!(b.ttfb_hist.percentile(0.5), 700);
        // Counter-only records must not count as requests.
        assert_eq!(b.reqs, 0);
    }

    #[test]
    fn ring_wraparound_resets_the_reused_slot() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(100, 0),
            0.0,
            T0,
        );
        // Exactly one full ring cycle later: same physical slot, new minute.
        let t1 = T0 + RING_BUCKETS as u64 * BUCKET_SECS;
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(7, 0),
            0.0,
            t1,
        );
        // The old bucket's data must be gone from the slot.
        let buckets = store.window_at("claude", 7 * 86_400, t1);
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0].ts, t1);
        assert_eq!(buckets[0].sub_in, 7);
        assert_eq!(buckets[0].reqs, 1);
    }

    #[test]
    fn stale_buckets_from_a_previous_cycle_are_excluded_from_windows() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(1, 0),
            0.0,
            T0,
        );
        // Move now far past the ring span without touching the old slot: the
        // stale bucket still physically exists but must not appear.
        let much_later = T0 + 2 * RING_BUCKETS as u64 * BUCKET_SECS;
        let buckets = store.window_at("claude", 3600, much_later);
        assert!(buckets.is_empty());
    }

    #[test]
    fn window_extraction_across_physical_wrap_is_ordered() {
        let mut store = ThroughputStore::new();
        // Choose a base whose minute index sits at the end of the ring, so
        // consecutive minutes straddle the physical Vec boundary.
        let minute = {
            let m = T0 / BUCKET_SECS;
            m + (RING_BUCKETS as u64 - (m % RING_BUCKETS as u64)) - 1
        };
        assert_eq!(minute % RING_BUCKETS as u64, RING_BUCKETS as u64 - 1);
        let t_last = minute * BUCKET_SECS; // physical index RING_BUCKETS-1
        let t_next = t_last + BUCKET_SECS; // physical index 0
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(1, 0),
            0.0,
            t_last,
        );
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(2, 0),
            0.0,
            t_next,
        );
        let buckets = store.window_at("claude", 300, t_next);
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].ts, t_last);
        assert_eq!(buckets[1].ts, t_next);
        assert_eq!(buckets[0].sub_in, 1);
        assert_eq!(buckets[1].sub_in, 2);
    }

    #[test]
    fn window_cutoff_excludes_older_buckets() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(1, 0),
            0.0,
            T0,
        );
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(2, 0),
            0.0,
            T0 + 600,
        );
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(3, 0),
            0.0,
            T0 + 1200,
        );
        // Window of 10 minutes at T0+1200 excludes the T0 bucket.
        let buckets = store.window_at("claude", 600, T0 + 1200);
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].ts, T0 + 600);
        assert_eq!(buckets[1].ts, T0 + 1200);
    }

    #[test]
    fn empty_buckets_are_omitted() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(1, 0),
            0.0,
            T0,
        );
        // Skip 5 minutes, record again — the gap yields no buckets.
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(2, 0),
            0.0,
            T0 + 300,
        );
        let buckets = store.window_at("claude", 3600, T0 + 300);
        assert_eq!(buckets.len(), 2);
    }

    #[test]
    fn unknown_pool_window_is_empty() {
        let store = ThroughputStore::new();
        assert!(store.window_at("nope", 3600, T0).is_empty());
    }

    #[test]
    fn pools_are_isolated() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(1, 0),
            0.0,
            T0,
        );
        store.record_tokens_at(
            "codex",
            false,
            false,
            crate::pricing::TokenSpend::uncached(2, 0),
            0.0,
            T0,
        );
        let claude = store.window_at("claude", 60, T0);
        let codex = store.window_at("codex", 60, T0);
        assert_eq!(claude.len(), 1);
        assert_eq!(codex.len(), 1);
        assert_eq!(claude[0].sub_in, 1);
        assert_eq!(codex[0].sub_in, 2);
    }

    #[test]
    fn totals_merge_all_fields_and_histograms() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend::uncached(10, 20),
            0.0,
            T0,
        );
        store.record_tokens_at(
            "claude",
            true,
            true,
            crate::pricing::TokenSpend::uncached(30, 40),
            1.25,
            T0 + 60,
        );
        store.record_attempt_at("claude", T0);
        store.record_attempt_at("claude", T0 + 60);
        store.record_429_at("claude", T0 + 60);
        store.record_5xx_at("claude", T0);
        store.record_client_error_at("claude", T0);
        store.record_ttfb_at("claude", 100, T0);
        store.record_ttfb_at("claude", 100, T0 + 60);
        let buckets = store.window_at("claude", 3600, T0 + 60);
        let totals = ThroughputStore::totals(&buckets);
        assert_eq!(totals.ts, 0);
        assert_eq!(totals.sub_in, 10);
        assert_eq!(totals.sub_out, 20);
        assert_eq!(totals.paid_in, 30);
        assert_eq!(totals.paid_out, 40);
        assert_eq!(totals.reqs, 2);
        assert_eq!(totals.paid_reqs, 1);
        assert_eq!(totals.warm_paid_reqs, 1);
        assert_eq!(totals.attempts, 2);
        assert_eq!(totals.n429, 1);
        assert_eq!(totals.n5xx, 1);
        assert_eq!(totals.client_errors, 1);
        assert!((totals.paid_usd - 1.25).abs() < 1e-9);
        assert_eq!(totals.ttfb_hist.0[2], 2); // two samples at bound 100
        assert_eq!(totals.ttfb_hist.percentile(0.5), 100);
    }

    #[test]
    fn totals_of_empty_slice_is_default() {
        let totals = ThroughputStore::totals(&[]);
        assert_eq!(totals.ts, 0);
        assert_eq!(totals.reqs, 0);
        assert_eq!(totals.ttfb_hist.percentile(0.95), 0);
    }

    /// DEF-137: throughput must count the CACHED prompt, or Anthropic traffic
    /// reads ~636x smaller than OpenAI traffic of the same real size — Anthropic
    /// reports `input_tokens` as the uncached remainder while OpenAI's
    /// `prompt_tokens` is the whole prompt.
    #[test]
    fn cached_prompt_tokens_count_toward_throughput() {
        let mut store = ThroughputStore::new();
        // One Claude Code shaped turn: 2 uncached, 575k cache-read, 1.2k
        // cache-write, 969 out. Verbatim proportions from a production row.
        store.record_tokens_at(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend {
                input: 2,
                cache_read: 575_321,
                cache_creation: 1_194,
                cache_creation_1h: 0,
                output: 969,
            },
            0.0,
            T0,
        );
        let total = ThroughputStore::totals(&store.window_at("claude", 3600, T0));
        assert_eq!(total.sub_in, 2, "uncached input stays its own column");
        assert_eq!(total.sub_cache_in, 576_515, "cache read + write");
        assert_eq!(total.sub_out, 969);
        assert_eq!(
            total.total_tokens(),
            577_486,
            "throughput counts every class"
        );
        // The old basis — the bug — would have reported 971.
        assert!(
            total.total_tokens() > (total.sub_in + total.sub_out) * 500,
            "cache must dominate this shape, else the fixture is unrealistic"
        );
    }

    /// A Codex-shaped turn has no cache split, so its total is unchanged by the
    /// fix. Both pools now measure the same thing.
    #[test]
    fn openai_shaped_turn_is_unaffected_by_the_cache_columns() {
        let mut store = ThroughputStore::new();
        store.record_tokens_at(
            "codex",
            false,
            false,
            crate::pricing::TokenSpend::uncached(125_926, 402),
            0.0,
            T0,
        );
        let total = ThroughputStore::totals(&store.window_at("codex", 3600, T0));
        assert_eq!(total.sub_cache_in, 0);
        assert_eq!(total.total_tokens(), 126_328);
        assert_eq!(
            total.total_tokens(),
            total.sub_in + total.sub_out,
            "no cache split means the old and new bases agree"
        );
    }
}
