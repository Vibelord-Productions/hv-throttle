-- hv-inference store, PostgreSQL edition, migration
-- 0002_usage_fact_tokenomics_dimensions. Paired with
-- sqlite/0002_usage_fact_tokenomics_dimensions.sql.
--
-- The platform halves of Linear BEY-7571 (cache-write lifetime split),
-- BEY-7574 (request class) and BEY-7575 (capacity class, client class,
-- service tier), in hv-inference's own store (A34; store design:
-- bw-tools.throttle-runtime, BEY-7544). The DDL and CHECKs are the reference
-- implementation's (bw-tools `feat/bey-7571-platform-wire-halves` at
-- fa0bcac2c3, its provisional donor migration 0078), moved from
-- `usage.facts` onto `hv_inference.usage_facts`. That donor file never applies
-- here: the donor chain is frozen at 0082 and this store keeps its own
-- journal.
--
-- THE WIRE SHAPES ARE THE RUNTIME LANE'S PIN (2026-11-08, comments on
-- BEY-7571/7574/7575): additive on `UsageFact`, every field optional, absent
-- = not reported, no schema-version bump. So every column here is nullable
-- with no default and no backfill: NULL is "not reported", never a zero or a
-- guessed class.
--
--   native_cache_write_5m_tokens, native_cache_write_1h_tokens: the
--     provider's cache-write split by lifetime. The total stays
--     `cache_write_tokens` under `cache_write_state`, and the native total
--     stays `native_cache_write_tokens`; the split never replaces either.
--     When both parts and the native total are present the parts sum to the
--     total (`facts_cache_write_split_sum_check`); both parts are
--     non-negative (`facts_cache_write_split_nonnegative_check`, mirroring the
--     wire's Option<u64>: with a negative part a sum CHECK alone would admit
--     15 + (-5) = 10). A provider that reports one cache-write figure leaves
--     both parts NULL.
--   request_class: the edge's 14-value RequestClass, snake case. NULL = the
--     fact predates the field; `unknown` = classified as unknown (the edge
--     ships `unknown` until the T1 vocabulary pin).
--   capacity_class: the money-authority axis, subscription | api_key |
--     overflow | reserved. `lane` (three values) stays as it is; a static-key
--     pool and the paid overflow lane are both `paid` on `lane`.
--   client_class: the G0 client identity profile id (BEY-7407's registry),
--     an opaque bounded name of 1..=64 characters matching ^[a-z][a-z0-9-]*$.
--     The runtime registry owns the list; the store pins the grammar.
--   service_tier: the forwarded body's tier as the edge classifies it,
--     standard | priority | flex | batch. Not the tariff vocabulary
--     (standard | fast | ultrafast | batch | flex); nothing maps one onto the
--     other.
--
-- Closed vocabularies are text + named CHECK (0001's doctrine). The Rust
-- twins in src/store/vocab.rs are read out of this file and its SQLite pair
-- by `store::vocab::tests`.
--
-- The CHECKs are declared validated: every row this migration did not write
-- carries NULL in all six columns, so no existing row can violate them.
--
-- Not carried from the donor file: the lake export columns and the workload
-- `cache_policy` widening belong to the donor's DuckDB lake and economics
-- tables, which this store does not hold (docs/architecture/data-model/
-- hv-inference.md, DM-HVI-USAGE-LAKE). The fold target is this store's 0003.

ALTER TABLE hv_inference.usage_facts
  ADD COLUMN native_cache_write_5m_tokens bigint,
  ADD COLUMN native_cache_write_1h_tokens bigint,
  ADD COLUMN request_class                text
    CONSTRAINT facts_request_class_check
    CHECK (request_class IN ('main', 'subagent', 'workflow', 'compaction', 'auxiliary',
                             'side_reply', 'title', 'recap', 'review', 'memory', 'prewarm',
                             'guardian', 'other', 'unknown')),
  ADD COLUMN capacity_class               text
    CONSTRAINT facts_capacity_class_check
    CHECK (capacity_class IN ('subscription', 'api_key', 'overflow', 'reserved')),
  ADD COLUMN client_class                 text
    CONSTRAINT facts_client_class_check
    CHECK (char_length(client_class) BETWEEN 1 AND 64
           AND client_class ~ '^[a-z][a-z0-9-]*$'),
  ADD COLUMN service_tier                 text
    CONSTRAINT facts_service_tier_check
    CHECK (service_tier IN ('standard', 'priority', 'flex', 'batch'));

ALTER TABLE hv_inference.usage_facts
  ADD CONSTRAINT facts_cache_write_split_sum_check
  CHECK (native_cache_write_5m_tokens IS NULL
         OR native_cache_write_1h_tokens IS NULL
         OR native_cache_write_tokens IS NULL
         OR native_cache_write_5m_tokens + native_cache_write_1h_tokens
            = native_cache_write_tokens);
ALTER TABLE hv_inference.usage_facts
  ADD CONSTRAINT facts_cache_write_split_nonnegative_check
  CHECK ((native_cache_write_5m_tokens IS NULL OR native_cache_write_5m_tokens >= 0)
         AND (native_cache_write_1h_tokens IS NULL OR native_cache_write_1h_tokens >= 0));
