-- hv-inference store, SQLite edition, migration 0009_team_usage. Paired with
-- postgres/0009_team_usage.sql, which carries the provenance (team wave PR 8)
-- and the meaning of each column.
--
-- Dialect differences only:
--   * uuid columns are TEXT with an unnamed shape CHECK, as in 0001 to 0004;
--     timestamptz is INTEGER microseconds since the epoch.
--   * SQLite has no row-level security: one person owns the file, and every
--     read binds the organization.

CREATE TABLE hv_inference_quota_observations (
  organization_id  TEXT    NOT NULL CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  pool             TEXT    NOT NULL
    CONSTRAINT quota_observations_pool_check CHECK (length(pool) BETWEEN 1 AND 64),
  kind             TEXT    NOT NULL
    CONSTRAINT quota_observations_kind_check CHECK (kind IN ('five_hour', 'seven_day')),
  observed_at      INTEGER NOT NULL,
  utilisation_ppm  INTEGER
    CONSTRAINT quota_observations_utilisation_check
    CHECK (utilisation_ppm BETWEEN 0 AND 1000000),
  source           TEXT    NOT NULL
    CONSTRAINT quota_observations_source_check CHECK (length(source) BETWEEN 1 AND 64),
  CONSTRAINT quota_observations_pkey PRIMARY KEY (organization_id, pool, kind, observed_at)
) STRICT;

CREATE TABLE hv_inference_usage_reads (
  read_id              TEXT    NOT NULL CHECK (length(read_id) = 36 AND read_id NOT GLOB '*[^0-9a-f-]*'),
  read_at              INTEGER NOT NULL,
  reader_principal_id  TEXT    NOT NULL
    CONSTRAINT usage_reads_reader_check CHECK (length(reader_principal_id) BETWEEN 1 AND 128),
  organization_id      TEXT    NOT NULL CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  role                 TEXT    NOT NULL
    CONSTRAINT usage_reads_role_check CHECK (role IN ('member', 'admin', 'owner')),
  window_from          INTEGER NOT NULL,
  window_to            INTEGER NOT NULL,
  commission           TEXT
    CONSTRAINT usage_reads_commission_check CHECK (length(commission) BETWEEN 1 AND 128),
  facts_through        INTEGER NOT NULL
    CONSTRAINT usage_reads_facts_through_check CHECK (facts_through >= 0),
  CONSTRAINT usage_reads_pkey PRIMARY KEY (read_id),
  CONSTRAINT usage_reads_window_check CHECK (window_to > window_from)
) STRICT;

CREATE INDEX usage_reads_organization_watermark_ix
  ON hv_inference_usage_reads (organization_id, facts_through);

CREATE INDEX facts_organization_request_ix
  ON hv_inference_usage_facts (organization_id, request_id);
CREATE INDEX facts_organization_operation_request_ix
  ON hv_inference_usage_facts (organization_id, operation_id, request_id);
