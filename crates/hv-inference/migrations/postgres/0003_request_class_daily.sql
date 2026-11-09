-- hv-inference store, PostgreSQL edition, migration 0003_request_class_daily.
-- Paired with sqlite/0003_request_class_daily.sql.
--
-- The request-class rollup (Linear BEY-7574, BEY-7575, BEY-7571; store
-- design: bw-tools.throttle-runtime, BEY-7544): one row per (day,
-- deployment, organization, grain, provider, model, capacity class, request
-- class, service tier) of the day's request and refusal facts. The columns
-- and CHECKs are the reference implementation's `analytics.request_class_daily`
-- (bw-tools fa0bcac2c3, donor 0078), moved into this store as
-- `hv_inference.request_class_daily`.
--
-- STORE-SIDE, NOT DUCKDB. The donor folds it with the pinned DuckDB CLI over
-- Parquet parts of the lake. Here the store folds it with its own SQL on each
-- adapter (src/store/postgres.rs and src/store/sqlite.rs,
-- `REFRESH_REQUEST_CLASS_DAILY`): delete then insert for one organization and
-- one UTC day, in one transaction. The parity test proves both adapters fold
-- the same facts into the same rows.
--
-- THE GRAINS are the donor rollup's three: organization (grain_mask 3),
-- team (1) and team + user (0), each carrying the declared
-- `attribution_grain`, so a member's read keeps the install-login rule.
-- `request_class_daily_grain_check` refuses a row that leaked a finer key
-- into a coarser grain.
--
-- THE LABELS ARE THE FACT'S, VERBATIM. capacity_class, request_class and
-- service_tier are grouped exactly as stored: never mapped, defaulted or
-- derived from `lane`, `fast` or a model name. A classifier-class fact
-- (guardian) stays its own class, never `main`; an overflow fact stays
-- `overflow`, never `subscription`; an unreported label is its own NULL key.
--
-- COUNTS BY KIND, SUMS WITH THEIR MEASURED COUNTS. request_count and
-- refusal_count count facts by kind. Each token sum, the cache-write split
-- sums, and settled and list cost sit beside the count of facts that measured
-- them. Nothing is coalesced: an unmeasured sum is NULL with a measured count
-- of 0.
--
-- `last_fact_watermark` is the greatest `ingest_xid8` folded: a transaction
-- id here, the store's commit sequence on SQLite. It is a per-dialect value,
-- so the bounded read does not select it.

CREATE TABLE hv_inference.request_class_daily (
  bucket_date                       date     NOT NULL,
  deployment_id                     uuid     NOT NULL,
  organization_id                   uuid     NOT NULL,
  team_id                           uuid,
  user_id                           uuid,
  attribution_grain                 text,
  grain_mask                        smallint NOT NULL
    CONSTRAINT request_class_daily_grain_mask_check CHECK (grain_mask IN (0, 1, 3)),
  provider                          text,
  model                             text,
  capacity_class                    text
    CONSTRAINT request_class_daily_capacity_class_check
    CHECK (capacity_class IN ('subscription', 'api_key', 'overflow', 'reserved')),
  request_class                     text
    CONSTRAINT request_class_daily_request_class_check
    CHECK (request_class IN ('main', 'subagent', 'workflow', 'compaction', 'auxiliary',
                             'side_reply', 'title', 'recap', 'review', 'memory', 'prewarm',
                             'guardian', 'other', 'unknown')),
  service_tier                      text
    CONSTRAINT request_class_daily_service_tier_check
    CHECK (service_tier IN ('standard', 'priority', 'flex', 'batch')),
  request_count                     bigint   NOT NULL,
  refusal_count                     bigint   NOT NULL,
  input_tokens_sum                  bigint,
  input_tokens_measured             bigint   NOT NULL,
  cache_write_tokens_sum            bigint,
  cache_write_tokens_measured       bigint   NOT NULL,
  cache_read_tokens_sum             bigint,
  cache_read_tokens_measured        bigint   NOT NULL,
  output_tokens_sum                 bigint,
  output_tokens_measured            bigint   NOT NULL,
  delivered_output_tokens_sum       bigint,
  delivered_output_tokens_measured  bigint   NOT NULL,
  cache_write_5m_tokens_sum         bigint,
  cache_write_5m_tokens_measured    bigint   NOT NULL,
  cache_write_1h_tokens_sum         bigint,
  cache_write_1h_tokens_measured    bigint   NOT NULL,
  settled_cost_micros_sum           bigint,
  settled_cost_micros_measured      bigint   NOT NULL,
  list_cost_micros_sum              bigint,
  list_cost_micros_measured         bigint   NOT NULL,
  last_fact_watermark               bigint   NOT NULL,
  CONSTRAINT request_class_daily_grain_check
    CHECK ((grain_mask = 3 AND team_id IS NULL AND user_id IS NULL)
           OR (grain_mask = 1 AND user_id IS NULL)
           OR grain_mask = 0)
);

CREATE INDEX request_class_daily_org_bucket_ix
  ON hv_inference.request_class_daily (organization_id, grain_mask, bucket_date);
CREATE INDEX request_class_daily_deployment_bucket_ix
  ON hv_inference.request_class_daily (deployment_id, bucket_date);

ALTER TABLE hv_inference.request_class_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.request_class_daily FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.request_class_daily FOR ALL
  USING (organization_id = nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('app.current_org', true), '')::uuid);
