-- hv-inference store, SQLite edition, migration
-- 0002_usage_fact_tokenomics_dimensions. Paired with
-- postgres/0002_usage_fact_tokenomics_dimensions.sql, which carries the
-- provenance and the meaning of each column (Linear BEY-7571, BEY-7574,
-- BEY-7575; store design: bw-tools.throttle-runtime, BEY-7544).
--
-- Dialect differences only:
--   * SQLite cannot add a table constraint to an existing table, so the two
--     cache-write split CHECKs are column constraints on
--     `native_cache_write_1h_tokens`, the second part to be added; a SQLite
--     column CHECK may read the row's other columns. Their names are
--     PostgreSQL's, and they refuse the same rows.
--   * ^[a-z][a-z0-9-]*$ is spelled with GLOB, which is case-sensitive and
--     matches by code point: the first character is a-z and no character is
--     outside a-z, 0-9 and '-'. length() counts characters, as PostgreSQL's
--     char_length() does.
--   * ADD COLUMN tests each new CHECK against every existing row; every
--     existing row carries NULL in all six columns, so none can fail.

ALTER TABLE hv_inference_usage_facts ADD COLUMN native_cache_write_5m_tokens INTEGER;
ALTER TABLE hv_inference_usage_facts ADD COLUMN native_cache_write_1h_tokens INTEGER
  CONSTRAINT facts_cache_write_split_sum_check
  CHECK (native_cache_write_5m_tokens IS NULL
         OR native_cache_write_1h_tokens IS NULL
         OR native_cache_write_tokens IS NULL
         OR native_cache_write_5m_tokens + native_cache_write_1h_tokens
            = native_cache_write_tokens)
  CONSTRAINT facts_cache_write_split_nonnegative_check
  CHECK ((native_cache_write_5m_tokens IS NULL OR native_cache_write_5m_tokens >= 0)
         AND (native_cache_write_1h_tokens IS NULL OR native_cache_write_1h_tokens >= 0));
ALTER TABLE hv_inference_usage_facts ADD COLUMN request_class TEXT
  CONSTRAINT facts_request_class_check
  CHECK (request_class IN ('main', 'subagent', 'workflow', 'compaction', 'auxiliary',
                           'side_reply', 'title', 'recap', 'review', 'memory', 'prewarm',
                           'guardian', 'other', 'unknown'));
ALTER TABLE hv_inference_usage_facts ADD COLUMN capacity_class TEXT
  CONSTRAINT facts_capacity_class_check
  CHECK (capacity_class IN ('subscription', 'api_key', 'overflow', 'reserved'));
ALTER TABLE hv_inference_usage_facts ADD COLUMN client_class TEXT
  CONSTRAINT facts_client_class_check
  CHECK (length(client_class) BETWEEN 1 AND 64
         AND client_class GLOB '[a-z]*'
         AND client_class NOT GLOB '*[^a-z0-9-]*');
ALTER TABLE hv_inference_usage_facts ADD COLUMN service_tier TEXT
  CONSTRAINT facts_service_tier_check
  CHECK (service_tier IN ('standard', 'priority', 'flex', 'batch'));
