-- hv-inference store, PostgreSQL edition, migration 0009_team_usage. Paired
-- with sqlite/0009_team_usage.sql.
--
-- THE TEAM USAGE READ (team wave PR 8, Linear BEY-7686; the store owner's
-- team wave spec, docs/implementation/inference/team-prs-5-8.md section 4,
-- "Stores"). Two tables, both organization-scoped, next in the one
-- forward-only hv_inference chain after PR 5's and PR 6's pairs.
--
--   quota_observations (DM-HVI-QUOTA-OBSERVATION): what the quota poller
--     observed for one pool and meter at one instant. `utilisation_ppm` is
--     the window's utilisation in parts per million (the port's
--     `QuotaMovement` unit), NULL when the observation carried none: never
--     0, never the previous reading. `kind` is the meter, five_hour or
--     seven_day (the port's `QuotaWindow`). One reading per instant: the key
--     is (organization_id, pool, kind, observed_at). The usage route reads
--     the latest reading at or before each end of a window (quota_movement)
--     and the allocation meter's readings over a fee period (the
--     allocated-fee basis); nothing here is routing authority.
--
--   usage_reads (DM-HVI-USAGE-READ): one audit row per served usage
--     document: who read (`reader_principal_id`, the introspected person, and
--     the session's `role`), which organization and window, the commission
--     filter when one was given, and `facts_through`, the watermark served.
--     No payload. The route refuses to serve a watermark below the greatest
--     one already served for the organization (a store inconsistency,
--     refused rather than averaged away; J9), and this table is what it
--     compares against.
--
--   The R5 read's indexes on usage_facts (PR 6's 0006 left them to this
--   route): facts by request, and by operation then request, per
--   organization, the order the grouping and the run receipt's join read.
--
-- Row-level security as 0004: ENABLE + FORCE, the org_isolation policy on
-- `app.current_org`, set per transaction by the adapter.

CREATE TABLE hv_inference.quota_observations (
  organization_id  uuid        NOT NULL,
  pool             text        NOT NULL
    CONSTRAINT quota_observations_pool_check CHECK (length(pool) BETWEEN 1 AND 64),
  kind             text        NOT NULL
    CONSTRAINT quota_observations_kind_check CHECK (kind IN ('five_hour', 'seven_day')),
  observed_at      timestamptz NOT NULL,
  utilisation_ppm  integer
    CONSTRAINT quota_observations_utilisation_check
    CHECK (utilisation_ppm BETWEEN 0 AND 1000000),
  source           text        NOT NULL
    CONSTRAINT quota_observations_source_check CHECK (length(source) BETWEEN 1 AND 64),
  CONSTRAINT quota_observations_pkey PRIMARY KEY (organization_id, pool, kind, observed_at)
);

CREATE TABLE hv_inference.usage_reads (
  read_id              uuid        NOT NULL,
  read_at              timestamptz NOT NULL,
  reader_principal_id  text        NOT NULL
    CONSTRAINT usage_reads_reader_check CHECK (length(reader_principal_id) BETWEEN 1 AND 128),
  organization_id      uuid        NOT NULL,
  role                 text        NOT NULL
    CONSTRAINT usage_reads_role_check CHECK (role IN ('member', 'admin', 'owner')),
  window_from          timestamptz NOT NULL,
  window_to            timestamptz NOT NULL,
  commission           text
    CONSTRAINT usage_reads_commission_check CHECK (length(commission) BETWEEN 1 AND 128),
  facts_through        bigint      NOT NULL
    CONSTRAINT usage_reads_facts_through_check CHECK (facts_through >= 0),
  CONSTRAINT usage_reads_pkey PRIMARY KEY (read_id),
  CONSTRAINT usage_reads_window_check CHECK (window_to > window_from)
);

CREATE INDEX usage_reads_organization_watermark_ix
  ON hv_inference.usage_reads (organization_id, facts_through);

CREATE INDEX facts_organization_request_ix
  ON hv_inference.usage_facts (organization_id, request_id);
CREATE INDEX facts_organization_operation_request_ix
  ON hv_inference.usage_facts (organization_id, operation_id, request_id);

ALTER TABLE hv_inference.quota_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.quota_observations FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.quota_observations FOR ALL
  USING (organization_id = nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('app.current_org', true), '')::uuid);

ALTER TABLE hv_inference.usage_reads ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.usage_reads FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.usage_reads FOR ALL
  USING (organization_id = nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('app.current_org', true), '')::uuid);
