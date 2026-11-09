-- hv-inference store, SQLite edition, migration 0001_usage_facts_baseline.
-- Paired with postgres/0001_usage_facts_baseline.sql: same number, same slug,
-- the same logical schema (crates/hv-inference/src/store/catalogue.rs), and
-- the parity test (src/store/parity.rs) holds the two to it. The PostgreSQL
-- file carries the full provenance note; this file records only what differs
-- by dialect.
--
-- ONE OWNER FILE. On Just me this is the owner SQLite file of hv-inferenced
-- (A34). SQLite has no schemas, so the PostgreSQL `hv_inference.<table>` is
-- `hv_inference_<table>` here: the journal is
-- `hv_inference_schema_migrations(version, applied_ms, sha256)`, the fact table
-- `hv_inference_usage_facts`. Index names are database-wide in SQLite and
-- schema-wide in PostgreSQL; the store uses one name for both.
--
-- TYPES BY A FIXED TABLE (catalogue.rs `Logical`). Every table is STRICT, so
-- a value of the wrong storage class is refused rather than coerced:
--   uuid        -> TEXT, canonical lower-case 36 characters (shape CHECK)
--   timestamptz -> INTEGER, microseconds since the Unix epoch, UTC
--                  (PostgreSQL's own resolution, so nothing is rounded)
--   bigint, integer, smallint -> INTEGER (the adapters' Rust types i64, i32
--                  and i16 bound the narrower widths)
--   boolean     -> INTEGER 0 or 1 (CHECK)
--   xid8        -> INTEGER: `ingest_xid8` is the store's commit sequence,
--                  assigned by the adapter once per write transaction
--                  (PostgreSQL's pg_current_xact_id() has no SQLite twin)
--   text        -> TEXT
-- The shape CHECKs that stand in for PostgreSQL types are unnamed, so the
-- named CHECKs are exactly PostgreSQL's and refuse a row by the same name.
--
-- NO ROW-LEVEL SECURITY. A Just me store serves one person (control store
-- plan section 7); more than one organization on one service is a
-- PostgreSQL deployment. Every adapter read and write still binds the
-- organization.

CREATE TABLE hv_inference_schema_migrations (
  version    INTEGER NOT NULL,
  applied_ms INTEGER NOT NULL,
  sha256     TEXT    NOT NULL,
  CONSTRAINT schema_migrations_pkey PRIMARY KEY (version),
  CONSTRAINT schema_migrations_version_check CHECK (version >= 1),
  CONSTRAINT schema_migrations_sha256_check
    CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*')
) STRICT;

CREATE TABLE hv_inference_usage_facts (
  -- 0009
  id                        TEXT    NOT NULL CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),
  occurred_at               INTEGER NOT NULL,
  deployment_id             TEXT    NOT NULL CHECK (length(deployment_id) = 36 AND deployment_id NOT GLOB '*[^0-9a-f-]*'),
  organization_id           TEXT    NOT NULL CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  team_id                   TEXT CHECK (length(team_id) = 36 AND team_id NOT GLOB '*[^0-9a-f-]*'),
  user_id                   TEXT CHECK (length(user_id) = 36 AND user_id NOT GLOB '*[^0-9a-f-]*'),
  workspace_id              TEXT CHECK (length(workspace_id) = 36 AND workspace_id NOT GLOB '*[^0-9a-f-]*'),
  session_id                TEXT CHECK (length(session_id) = 36 AND session_id NOT GLOB '*[^0-9a-f-]*'),
  machine_id                TEXT CHECK (length(machine_id) = 36 AND machine_id NOT GLOB '*[^0-9a-f-]*'),
  authority_id              TEXT CHECK (length(authority_id) = 36 AND authority_id NOT GLOB '*[^0-9a-f-]*'),
  account_id                TEXT CHECK (length(account_id) = 36 AND account_id NOT GLOB '*[^0-9a-f-]*'),
  provider                  TEXT
    CONSTRAINT facts_provider_check
    CHECK (provider IN ('anthropic', 'openai', 'kimi', 'deepseek', 'google', 'xai',
                        'alibaba', 'minimax', 'mistral', 'meta')),
  model                     TEXT,
  kind                      TEXT    NOT NULL
    CONSTRAINT facts_kind_check
    CHECK (kind IN ('request', 'refusal', 'tool_call', 'terminal')),
  flow_key                  TEXT,
  request_count             INTEGER NOT NULL DEFAULT 1,
  input_tokens              INTEGER,
  cache_write_tokens        INTEGER,
  cache_read_tokens         INTEGER,
  output_tokens             INTEGER,
  settled_cost_micros       INTEGER,
  latency_ms                INTEGER,
  refusal_reason            TEXT,
  http_status               INTEGER,
  source                    TEXT    NOT NULL,
  source_watermark          INTEGER NOT NULL,
  ingested_at               INTEGER NOT NULL
    DEFAULT (CAST((julianday('now') - 2440587.5) * 86400000000.0 AS INTEGER)),
  -- 0016
  source_event_id           TEXT    NOT NULL,
  ingest_xid8               INTEGER NOT NULL,
  -- 0033 (attribution_grain as 0053 widened it)
  lane                      TEXT
    CONSTRAINT facts_lane_check
    CHECK (lane IN ('subscription', 'paid', 'classifier')),
  fast                      INTEGER CHECK (fast IN (0, 1)),
  pool                      TEXT,
  requested_model           TEXT,
  ttfb_ms                   INTEGER,
  failure_stage             TEXT,
  list_cost_micros          INTEGER,
  delivered_output_tokens   INTEGER,
  attempt                   INTEGER,
  edge_version              TEXT,
  attribution_grain         TEXT
    CONSTRAINT facts_attribution_grain_check
    CHECK (attribution_grain IN ('install-login', 'lease-team', 'caller', 'lease-member')),
  actor_kind                TEXT,
  agent_id                  TEXT,
  parent_agent_id           TEXT,
  -- 0054
  experiment_id             TEXT,
  segment_id                TEXT,
  tariff_version            TEXT,
  served_model              TEXT,
  model_provenance          TEXT
    CONSTRAINT facts_model_provenance_check
    CHECK (model_provenance IN ('served', 'sent_fallback')),
  input_state               TEXT
    CONSTRAINT facts_input_state_check
    CHECK (input_state IN ('observed_positive', 'observed_zero', 'not_applicable', 'unknown')),
  cache_write_state         TEXT
    CONSTRAINT facts_cache_write_state_check
    CHECK (cache_write_state IN ('observed_positive', 'observed_zero', 'not_applicable', 'unknown')),
  cache_read_state          TEXT
    CONSTRAINT facts_cache_read_state_check
    CHECK (cache_read_state IN ('observed_positive', 'observed_zero', 'not_applicable', 'unknown')),
  output_state              TEXT
    CONSTRAINT facts_output_state_check
    CHECK (output_state IN ('observed_positive', 'observed_zero', 'not_applicable', 'unknown')),
  reasoning_state           TEXT
    CONSTRAINT facts_reasoning_state_check
    CHECK (reasoning_state IN ('observed_positive', 'observed_zero', 'not_applicable', 'unknown')),
  token_vector              TEXT
    CONSTRAINT facts_token_vector_check
    CHECK (token_vector IN ('disjoint', 'unsupported')),
  native_input_tokens       INTEGER,
  native_cache_read_tokens  INTEGER,
  native_cache_write_tokens INTEGER,
  native_output_tokens      INTEGER,
  native_reasoning_tokens   INTEGER,
  input_includes_cache      INTEGER CHECK (input_includes_cache IN (0, 1)),
  output_includes_reasoning INTEGER CHECK (output_includes_reasoning IN (0, 1)),

  CONSTRAINT usage_facts_pkey PRIMARY KEY (id, occurred_at),
  CONSTRAINT facts_source_identity UNIQUE (deployment_id, source, source_event_id, occurred_at),
  CONSTRAINT facts_grain_user_check
    CHECK (user_id IS NULL
           OR (attribution_grain IS NOT NULL
               AND attribution_grain IN ('install-login', 'lease-member'))),
  CONSTRAINT facts_input_state_count_check
    CHECK (input_state IS NULL
           OR (input_state = 'observed_positive' AND input_tokens IS NOT NULL AND input_tokens > 0
               AND (native_input_tokens IS NULL OR native_input_tokens >= input_tokens))
           OR (input_state = 'observed_zero' AND input_tokens IS NOT NULL AND input_tokens = 0
               AND (native_input_tokens IS NULL OR native_input_tokens >= 0))
           OR (input_state IN ('not_applicable', 'unknown') AND input_tokens IS NULL
               AND native_input_tokens IS NULL)),
  CONSTRAINT facts_cache_write_state_count_check
    CHECK (cache_write_state IS NULL
           OR (cache_write_state = 'observed_positive' AND cache_write_tokens IS NOT NULL AND cache_write_tokens > 0
               AND (native_cache_write_tokens IS NULL OR native_cache_write_tokens >= cache_write_tokens))
           OR (cache_write_state = 'observed_zero' AND cache_write_tokens IS NOT NULL AND cache_write_tokens = 0
               AND (native_cache_write_tokens IS NULL OR native_cache_write_tokens >= 0))
           OR (cache_write_state IN ('not_applicable', 'unknown') AND cache_write_tokens IS NULL
               AND native_cache_write_tokens IS NULL)),
  CONSTRAINT facts_cache_read_state_count_check
    CHECK (cache_read_state IS NULL
           OR (cache_read_state = 'observed_positive' AND cache_read_tokens IS NOT NULL AND cache_read_tokens > 0
               AND (native_cache_read_tokens IS NULL OR native_cache_read_tokens >= cache_read_tokens))
           OR (cache_read_state = 'observed_zero' AND cache_read_tokens IS NOT NULL AND cache_read_tokens = 0
               AND (native_cache_read_tokens IS NULL OR native_cache_read_tokens >= 0))
           OR (cache_read_state IN ('not_applicable', 'unknown') AND cache_read_tokens IS NULL
               AND native_cache_read_tokens IS NULL)),
  CONSTRAINT facts_output_state_count_check
    CHECK (output_state IS NULL
           OR (output_state = 'observed_positive' AND output_tokens IS NOT NULL AND output_tokens > 0
               AND (native_output_tokens IS NULL OR native_output_tokens >= output_tokens))
           OR (output_state = 'observed_zero' AND output_tokens IS NOT NULL AND output_tokens = 0
               AND (native_output_tokens IS NULL OR native_output_tokens >= 0))
           OR (output_state IN ('not_applicable', 'unknown') AND output_tokens IS NULL
               AND native_output_tokens IS NULL)),
  CONSTRAINT facts_reasoning_state_count_check
    CHECK (reasoning_state IS NULL
           OR (reasoning_state = 'observed_positive' AND native_reasoning_tokens IS NOT NULL AND native_reasoning_tokens > 0)
           OR (reasoning_state = 'observed_zero' AND native_reasoning_tokens IS NOT NULL AND native_reasoning_tokens = 0)
           OR (reasoning_state IN ('not_applicable', 'unknown') AND native_reasoning_tokens IS NULL)),
  -- `IS` is SQLite's null-safe equality: PostgreSQL's IS NOT DISTINCT FROM.
  CONSTRAINT facts_served_model_provenance_check
    CHECK (served_model IS NULL OR model_provenance IS 'served')
) STRICT;

CREATE INDEX facts_organization_occurred_ix ON hv_inference_usage_facts (organization_id, occurred_at);
CREATE INDEX facts_session_ix ON hv_inference_usage_facts (session_id);
CREATE INDEX facts_ingest_xid_ix ON hv_inference_usage_facts (ingest_xid8);
