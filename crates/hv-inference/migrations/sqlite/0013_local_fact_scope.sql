-- PROVISIONAL 0013: local fact scope for personal stores. Integrate renumbers this pair at composition.
-- The rebuild makes organization_id nullable and derives scope_key as the
-- organization UUID or the reserved local scope.

DROP INDEX IF EXISTS facts_organization_fact_seq_key;
ALTER TABLE hv_inference_usage_facts RENAME TO hv_inference_usage_facts_old;

CREATE TABLE hv_inference_usage_facts (
  -- 0009
  id                        TEXT    NOT NULL CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),
  occurred_at               INTEGER NOT NULL,
  deployment_id             TEXT    NOT NULL CHECK (length(deployment_id) = 36 AND deployment_id NOT GLOB '*[^0-9a-f-]*'),
  organization_id           TEXT CHECK (organization_id IS NULL OR (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*')),
  team_id                   TEXT CHECK (length(team_id) = 36 AND team_id NOT GLOB '*[^0-9a-f-]*'),
  user_id                   TEXT CHECK (length(user_id) = 36 AND user_id NOT GLOB '*[^0-9a-f-]*'),
  workspace_id              TEXT CHECK (length(workspace_id) = 36 AND workspace_id NOT GLOB '*[^0-9a-f-]*'),
  session_id                TEXT CHECK (length(session_id) = 36 AND session_id NOT GLOB '*[^0-9a-f-]*'),
  machine_id                TEXT CHECK (length(machine_id) = 36 AND machine_id NOT GLOB '*[^0-9a-f-]*'),
  authority_id              TEXT CHECK (length(authority_id) = 36 AND authority_id NOT GLOB '*[^0-9a-f-]*'),
  account_id                TEXT CHECK (length(account_id) = 36 AND account_id NOT GLOB '*[^0-9a-f-]*'),
  -- Step 1: no facts_provider_check.
  provider                  TEXT,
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
  -- 0002
  native_cache_write_5m_tokens INTEGER,
  native_cache_write_1h_tokens INTEGER
  CONSTRAINT facts_cache_write_split_sum_check
  CHECK (native_cache_write_5m_tokens IS NULL
         OR native_cache_write_1h_tokens IS NULL
         OR native_cache_write_tokens IS NULL
         OR native_cache_write_5m_tokens + native_cache_write_1h_tokens
            = native_cache_write_tokens)
  CONSTRAINT facts_cache_write_split_nonnegative_check
  CHECK ((native_cache_write_5m_tokens IS NULL OR native_cache_write_5m_tokens >= 0)
         AND (native_cache_write_1h_tokens IS NULL OR native_cache_write_1h_tokens >= 0)),
  request_class             TEXT
  CONSTRAINT facts_request_class_check
  CHECK (request_class IN ('main', 'subagent', 'workflow', 'compaction', 'auxiliary',
                           'side_reply', 'title', 'recap', 'review', 'memory', 'prewarm',
                           'guardian', 'other', 'unknown')),
  capacity_class            TEXT
  CONSTRAINT facts_capacity_class_check
  CHECK (capacity_class IN ('subscription', 'api_key', 'overflow', 'reserved')),
  client_class              TEXT
  CONSTRAINT facts_client_class_check
  CHECK (length(client_class) BETWEEN 1 AND 64
         AND client_class GLOB '[a-z]*'
         AND client_class NOT GLOB '*[^a-z0-9-]*'),
  service_tier              TEXT
  CONSTRAINT facts_service_tier_check
  CHECK (service_tier IN ('standard', 'priority', 'flex', 'batch')),
  -- 0004
  fact_seq                  INTEGER NOT NULL DEFAULT 0
  CONSTRAINT facts_fact_seq_check CHECK (fact_seq >= 1),
  -- 0006: preserve the team budget basis, coverage and R5 keys.
  basis TEXT
  CONSTRAINT facts_basis_check CHECK (basis IN ('overflow_list_price', 'subscription')),
  turn_key TEXT,
  commission TEXT
  CONSTRAINT facts_commission_check CHECK (length(commission) >= 1),
  request_id TEXT
  CHECK (length(request_id) = 36 AND request_id NOT GLOB '*[^0-9a-f-]*'),
  operation_id TEXT
  CHECK (length(operation_id) = 36 AND operation_id NOT GLOB '*[^0-9a-f-]*'),
  settlement_coverage TEXT
  CONSTRAINT facts_settlement_coverage_check
  CHECK (settlement_coverage IN ('known', 'pending', 'unknown')),
  -- Steps 2 to 4 (this migration): no default, so an insert must name a
  -- revision; the copy below gives existing rows the sentinel.
  catalog_revision          TEXT    NOT NULL
    CONSTRAINT facts_catalog_revision_check
    CHECK ((length(catalog_revision) = 13
            AND length(CAST(catalog_revision AS BLOB)) = 13
            AND catalog_revision NOT GLOB '*[^0-9a-f]*')
           OR catalog_revision = 'pre-catalog'),
  scope_key                 TEXT GENERATED ALWAYS AS (coalesce(organization_id, 'local')) STORED NOT NULL,

  CONSTRAINT usage_facts_pkey PRIMARY KEY (id, occurred_at),
  CONSTRAINT facts_source_identity UNIQUE (deployment_id, source, source_event_id, occurred_at),
  CONSTRAINT facts_scope_key_check
    CHECK (scope_key = 'local' OR (length(scope_key) = 36 AND scope_key NOT GLOB '*[^0-9a-f-]*')),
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

INSERT INTO hv_inference_usage_facts ("id", "occurred_at", "deployment_id", "organization_id", "team_id", "user_id", "workspace_id", "session_id", "machine_id", "authority_id", "account_id", "provider", "model", "kind", "flow_key", "request_count", "input_tokens", "cache_write_tokens", "cache_read_tokens", "output_tokens", "settled_cost_micros", "latency_ms", "refusal_reason", "http_status", "source", "source_watermark", "ingested_at", "source_event_id", "ingest_xid8", "lane", "fast", "pool", "requested_model", "ttfb_ms", "failure_stage", "list_cost_micros", "delivered_output_tokens", "attempt", "edge_version", "attribution_grain", "actor_kind", "agent_id", "parent_agent_id", "experiment_id", "segment_id", "tariff_version", "served_model", "model_provenance", "input_state", "cache_write_state", "cache_read_state", "output_state", "reasoning_state", "token_vector", "native_input_tokens", "native_cache_read_tokens", "native_cache_write_tokens", "native_output_tokens", "native_reasoning_tokens", "input_includes_cache", "output_includes_reasoning", "native_cache_write_5m_tokens", "native_cache_write_1h_tokens", "request_class", "capacity_class", "client_class", "service_tier", "fact_seq", "basis", "turn_key", "commission", "request_id", "operation_id", "settlement_coverage", "catalog_revision")
SELECT "id", "occurred_at", "deployment_id", "organization_id", "team_id", "user_id", "workspace_id", "session_id", "machine_id", "authority_id", "account_id", "provider", "model", "kind", "flow_key", "request_count", "input_tokens", "cache_write_tokens", "cache_read_tokens", "output_tokens", "settled_cost_micros", "latency_ms", "refusal_reason", "http_status", "source", "source_watermark", "ingested_at", "source_event_id", "ingest_xid8", "lane", "fast", "pool", "requested_model", "ttfb_ms", "failure_stage", "list_cost_micros", "delivered_output_tokens", "attempt", "edge_version", "attribution_grain", "actor_kind", "agent_id", "parent_agent_id", "experiment_id", "segment_id", "tariff_version", "served_model", "model_provenance", "input_state", "cache_write_state", "cache_read_state", "output_state", "reasoning_state", "token_vector", "native_input_tokens", "native_cache_read_tokens", "native_cache_write_tokens", "native_output_tokens", "native_reasoning_tokens", "input_includes_cache", "output_includes_reasoning", "native_cache_write_5m_tokens", "native_cache_write_1h_tokens", "request_class", "capacity_class", "client_class", "service_tier", "fact_seq", "basis", "turn_key", "commission", "request_id", "operation_id", "settlement_coverage", "catalog_revision" FROM hv_inference_usage_facts_old;
DROP TABLE hv_inference_usage_facts_old;
CREATE UNIQUE INDEX facts_scope_fact_seq_key
  ON hv_inference_usage_facts (scope_key, fact_seq);
CREATE INDEX facts_organization_occurred_ix
  ON hv_inference_usage_facts (organization_id, occurred_at);
CREATE INDEX facts_session_ix ON hv_inference_usage_facts (session_id);
CREATE INDEX facts_ingest_xid_ix ON hv_inference_usage_facts (ingest_xid8);
CREATE INDEX facts_organization_request_ix
  ON hv_inference_usage_facts (organization_id, request_id);
CREATE INDEX facts_organization_operation_request_ix
  ON hv_inference_usage_facts (organization_id, operation_id, request_id);

ALTER TABLE hv_inference_fact_seq_cursors RENAME TO hv_inference_fact_seq_cursors_old;
CREATE TABLE hv_inference_fact_seq_cursors (
  scope_key TEXT NOT NULL
    CONSTRAINT fact_seq_cursors_scope_check
    CHECK (scope_key = 'local' OR (length(scope_key) = 36 AND scope_key NOT GLOB '*[^0-9a-f-]*')),
  next_seq INTEGER NOT NULL,
  CONSTRAINT fact_seq_cursors_pkey PRIMARY KEY (scope_key),
  CONSTRAINT fact_seq_cursors_next_seq_check CHECK (next_seq >= 1)
) STRICT;
INSERT INTO hv_inference_fact_seq_cursors (scope_key, next_seq)
SELECT organization_id, next_seq FROM hv_inference_fact_seq_cursors_old;
DROP TABLE hv_inference_fact_seq_cursors_old;
