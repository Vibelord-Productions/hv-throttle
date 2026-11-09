-- hv-inference store, SQLite edition, migration 0003_request_class_daily.
-- Paired with postgres/0003_request_class_daily.sql, which carries the
-- provenance, the grains and the folding rules (Linear BEY-7574, BEY-7575,
-- BEY-7571; store design: bw-tools.throttle-runtime, BEY-7544).
--
-- Dialect differences only: `bucket_date` is TEXT in ISO form (YYYY-MM-DD,
-- shape CHECK), so it orders as PostgreSQL's date does; uuids are TEXT with
-- the shape CHECK of 0001; `last_fact_watermark` is the greatest commit
-- sequence folded.

CREATE TABLE hv_inference_request_class_daily (
  bucket_date                       TEXT    NOT NULL
    CHECK (bucket_date GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]'),
  deployment_id                     TEXT    NOT NULL CHECK (length(deployment_id) = 36 AND deployment_id NOT GLOB '*[^0-9a-f-]*'),
  organization_id                   TEXT    NOT NULL CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  team_id                           TEXT CHECK (length(team_id) = 36 AND team_id NOT GLOB '*[^0-9a-f-]*'),
  user_id                           TEXT CHECK (length(user_id) = 36 AND user_id NOT GLOB '*[^0-9a-f-]*'),
  attribution_grain                 TEXT,
  grain_mask                        INTEGER NOT NULL
    CONSTRAINT request_class_daily_grain_mask_check CHECK (grain_mask IN (0, 1, 3)),
  provider                          TEXT,
  model                             TEXT,
  capacity_class                    TEXT
    CONSTRAINT request_class_daily_capacity_class_check
    CHECK (capacity_class IN ('subscription', 'api_key', 'overflow', 'reserved')),
  request_class                     TEXT
    CONSTRAINT request_class_daily_request_class_check
    CHECK (request_class IN ('main', 'subagent', 'workflow', 'compaction', 'auxiliary',
                             'side_reply', 'title', 'recap', 'review', 'memory', 'prewarm',
                             'guardian', 'other', 'unknown')),
  service_tier                      TEXT
    CONSTRAINT request_class_daily_service_tier_check
    CHECK (service_tier IN ('standard', 'priority', 'flex', 'batch')),
  request_count                     INTEGER NOT NULL,
  refusal_count                     INTEGER NOT NULL,
  input_tokens_sum                  INTEGER,
  input_tokens_measured             INTEGER NOT NULL,
  cache_write_tokens_sum            INTEGER,
  cache_write_tokens_measured       INTEGER NOT NULL,
  cache_read_tokens_sum             INTEGER,
  cache_read_tokens_measured        INTEGER NOT NULL,
  output_tokens_sum                 INTEGER,
  output_tokens_measured            INTEGER NOT NULL,
  delivered_output_tokens_sum       INTEGER,
  delivered_output_tokens_measured  INTEGER NOT NULL,
  cache_write_5m_tokens_sum         INTEGER,
  cache_write_5m_tokens_measured    INTEGER NOT NULL,
  cache_write_1h_tokens_sum         INTEGER,
  cache_write_1h_tokens_measured    INTEGER NOT NULL,
  settled_cost_micros_sum           INTEGER,
  settled_cost_micros_measured      INTEGER NOT NULL,
  list_cost_micros_sum              INTEGER,
  list_cost_micros_measured         INTEGER NOT NULL,
  last_fact_watermark               INTEGER NOT NULL,
  CONSTRAINT request_class_daily_grain_check
    CHECK ((grain_mask = 3 AND team_id IS NULL AND user_id IS NULL)
           OR (grain_mask = 1 AND user_id IS NULL)
           OR grain_mask = 0)
) STRICT;

CREATE INDEX request_class_daily_org_bucket_ix
  ON hv_inference_request_class_daily (organization_id, grain_mask, bucket_date);
CREATE INDEX request_class_daily_deployment_bucket_ix
  ON hv_inference_request_class_daily (deployment_id, bucket_date);
