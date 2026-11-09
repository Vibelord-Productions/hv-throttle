-- hv-inference store, PostgreSQL edition, migration 0001_usage_facts_baseline.
-- Paired with sqlite/0001_usage_facts_baseline.sql: same number, same slug,
-- the same logical schema (crates/hv-inference/src/store/catalogue.rs), and
-- the parity test (src/store/parity.rs) holds the two to it.
--
-- WHY THIS STORE EXISTS. Throttle's ledger data (usage facts and the
-- request-class fold) lives in hv-inference's own store: an owner SQLite file
-- on Just me and a PostgreSQL adapter on team and hosted servers, under the
-- same parity test as the service (A34, the coordinator's ruling of
-- 8 November 2026). Store design: bw-tools.throttle-runtime (Linear BEY-7544).
-- The donor's frozen chain (throttle-platform 0001..0082 in
-- `public.schema_migrations`) stays as it is; this store never writes it.
--
-- ITS OWN NAMESPACE AND JOURNAL. Everything lives in the `hv_inference` schema.
-- The journal is `hv_inference.schema_migrations(version, applied_ms, sha256)`:
-- one row per applied pair member, the sha256 of this dialect's file, written
-- in the same transaction as the migration. The store's writer schema is the
-- highest applied version; an absent journal is schema 0 (an absent store,
-- hypervibe.migration/1).
--
-- THE FACT AT TODAY'S SHAPE. `hv_inference.usage_facts` is the donor's
-- `usage.facts` as bw-tools e39a0c18 leaves it (the control slice Hypervibe
-- imported): 0009's columns, 0016's identity (`source_event_id`,
-- `ingest_xid8`), 0018's tenant-scoped `facts_source_identity`, 0033's
-- dimensions, 0053's widened grain and grain-user CHECK, and 0054's evidence
-- columns with their value-state CHECKs. Column order is the donor's physical
-- order after those migrations, so a donor row maps column for column.
--
-- What changes, and why:
--   * NOT PARTITIONED. The donor partitions by month of occurred_at, with a
--     custodian creating and retiring partitions (0017). Partitioning is
--     PostgreSQL-only and this store's SQLite twin has no equivalent, so the
--     store keeps one table. The primary key stays (id, occurred_at) and the
--     identity stays (deployment_id, source, source_event_id, occurred_at),
--     so a fact keeps the donor's identity. A retention custodian for this
--     table is future work of the store owner.
--   * PROVIDER AND KIND ARE TEXT + CHECK. The donor's two enum columns
--     (`capacity.provider`, `usage.fact_kind`) become text under named CHECKs,
--     which is the donor's own doctrine for closed vocabularies (0033: a CHECK
--     widens by a constraint swap under the same name; an enum value can never
--     be removed), and lets both dialects refuse a bad label by the same
--     constraint name.
--   * TEN PROVIDERS, NOT FOUR (a declared deviation from the e39a0c18
--     baseline). At e39a0c18, and in the imported throttle-platform
--     0001..0070, `capacity.provider` has four labels: anthropic, openai,
--     kimi (0002) and deepseek (0033). This CHECK also admits google, xai,
--     alibaba, minimax, mistral and meta, which the donor appended in
--     0071..0076 (bw-tools #921), pinned at bw-tools b27fb42366, the
--     tools-e2e tip that carries 0076. The order is the donor's enum order.
--   * NO DONOR ROLES. The donor's grants to throttle_rc_app and
--     throttle_rc_usage_maint, and the maintenance policies, are not carried:
--     those roles belong to the donor's deployment. Tenant isolation stays
--     row-level security on `app.current_org` (ENABLE + FORCE, 0009's
--     posture), which the adapter sets per transaction.
--   * NO PRE-FLIGHT BLOCKS. The donor's NOT VALID + count + VALIDATE blocks
--     (0038, 0054) exist to name rows a populated table could already violate.
--     This migration creates the table empty, so every CHECK is declared
--     validated.
--
-- Columns that open donor PRs add later (for example bw-tools #940's fact
-- trace) are not here; each lands as its own later pair when it re-pins.

CREATE SCHEMA hv_inference;

CREATE TABLE hv_inference.schema_migrations (
  version    bigint NOT NULL,
  applied_ms bigint NOT NULL,
  sha256     text   NOT NULL,
  CONSTRAINT schema_migrations_pkey PRIMARY KEY (version),
  CONSTRAINT schema_migrations_version_check CHECK (version >= 1),
  CONSTRAINT schema_migrations_sha256_check CHECK (sha256 ~ '^[0-9a-f]{64}$')
);

CREATE TABLE hv_inference.usage_facts (
  -- 0009
  id                        uuid        NOT NULL,
  occurred_at               timestamptz NOT NULL,
  deployment_id             uuid        NOT NULL,
  organization_id           uuid        NOT NULL,
  team_id                   uuid,
  user_id                   uuid,
  workspace_id              uuid,
  session_id                uuid,
  machine_id                uuid,
  authority_id              uuid,
  account_id                uuid,
  provider                  text
    CONSTRAINT facts_provider_check
    CHECK (provider IN ('anthropic', 'openai', 'kimi', 'deepseek', 'google', 'xai',
                        'alibaba', 'minimax', 'mistral', 'meta')),
  model                     text,
  kind                      text        NOT NULL
    CONSTRAINT facts_kind_check
    CHECK (kind IN ('request', 'refusal', 'tool_call', 'terminal')),
  flow_key                  text,
  request_count             integer     NOT NULL DEFAULT 1,
  input_tokens              bigint,
  cache_write_tokens        bigint,
  cache_read_tokens         bigint,
  output_tokens             bigint,
  settled_cost_micros       bigint,
  latency_ms                integer,
  refusal_reason            text,
  http_status               smallint,
  source                    text        NOT NULL,
  source_watermark          bigint      NOT NULL,
  ingested_at               timestamptz NOT NULL DEFAULT now(),
  -- 0016
  source_event_id           text        NOT NULL,
  ingest_xid8               xid8        NOT NULL DEFAULT pg_current_xact_id(),
  -- 0033 (attribution_grain as 0053 widened it)
  lane                      text
    CONSTRAINT facts_lane_check
    CHECK (lane IN ('subscription', 'paid', 'classifier')),
  fast                      boolean,
  pool                      text,
  requested_model           text,
  ttfb_ms                   integer,
  failure_stage             text,
  list_cost_micros          bigint,
  delivered_output_tokens   bigint,
  attempt                   integer,
  edge_version              text,
  attribution_grain         text
    CONSTRAINT facts_attribution_grain_check
    CHECK (attribution_grain IN ('install-login', 'lease-team', 'caller', 'lease-member')),
  actor_kind                text,
  agent_id                  text,
  parent_agent_id           text,
  -- 0054
  experiment_id             text,
  segment_id                text,
  tariff_version            text,
  served_model              text,
  model_provenance          text
    CONSTRAINT facts_model_provenance_check
    CHECK (model_provenance IN ('served', 'sent_fallback')),
  input_state               text
    CONSTRAINT facts_input_state_check
    CHECK (input_state IN ('observed_positive', 'observed_zero', 'not_applicable', 'unknown')),
  cache_write_state         text
    CONSTRAINT facts_cache_write_state_check
    CHECK (cache_write_state IN ('observed_positive', 'observed_zero', 'not_applicable', 'unknown')),
  cache_read_state          text
    CONSTRAINT facts_cache_read_state_check
    CHECK (cache_read_state IN ('observed_positive', 'observed_zero', 'not_applicable', 'unknown')),
  output_state              text
    CONSTRAINT facts_output_state_check
    CHECK (output_state IN ('observed_positive', 'observed_zero', 'not_applicable', 'unknown')),
  reasoning_state           text
    CONSTRAINT facts_reasoning_state_check
    CHECK (reasoning_state IN ('observed_positive', 'observed_zero', 'not_applicable', 'unknown')),
  token_vector              text
    CONSTRAINT facts_token_vector_check
    CHECK (token_vector IN ('disjoint', 'unsupported')),
  native_input_tokens       bigint,
  native_cache_read_tokens  bigint,
  native_cache_write_tokens bigint,
  native_output_tokens      bigint,
  native_reasoning_tokens   bigint,
  input_includes_cache      boolean,
  output_includes_reasoning boolean,

  CONSTRAINT usage_facts_pkey PRIMARY KEY (id, occurred_at),
  -- 0016 as 0018 scoped it to the deployment.
  CONSTRAINT facts_source_identity UNIQUE (deployment_id, source, source_event_id, occurred_at),
  -- 0053: only install-login and lease-member name a user. `IS NOT NULL AND`
  -- is load-bearing: a bare IN over a NULL grain is NULL, which a CHECK admits.
  CONSTRAINT facts_grain_user_check
    CHECK (user_id IS NULL
           OR (attribution_grain IS NOT NULL
               AND attribution_grain IN ('install-login', 'lease-member'))),
  -- 0054: a token value state agrees with its count and its native counter.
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
  CONSTRAINT facts_served_model_provenance_check
    CHECK (served_model IS NULL OR model_provenance IS NOT DISTINCT FROM 'served')
);

CREATE INDEX facts_organization_occurred_ix ON hv_inference.usage_facts (organization_id, occurred_at);
CREATE INDEX facts_session_ix ON hv_inference.usage_facts (session_id);
CREATE INDEX facts_ingest_xid_ix ON hv_inference.usage_facts (ingest_xid8);

ALTER TABLE hv_inference.usage_facts ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.usage_facts FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.usage_facts FOR ALL
  USING (organization_id = nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('app.current_org', true), '')::uuid);
