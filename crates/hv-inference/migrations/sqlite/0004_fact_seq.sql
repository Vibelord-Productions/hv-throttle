-- hv-inference store, SQLite edition, migration 0004_fact_seq. Paired with
-- postgres/0004_fact_seq.sql, which carries the provenance (the team wave
-- spec, bwllaming/hypervibe#205, team-prs-5-8.md section 4) and the meaning
-- of `fact_seq` and its cursor.
--
-- Dialect differences only:
--   * SQLite cannot ADD COLUMN ... NOT NULL without a non-NULL default, even
--     on an empty table. The column therefore declares DEFAULT 0 beside
--     `facts_fact_seq_check` (fact_seq >= 1), so the default can never be
--     stored: an insert that omits fact_seq is refused by that CHECK, as
--     PostgreSQL refuses it NOT NULL. ADD COLUMN tests the CHECK against every
--     existing row, so a store that already holds facts refuses here with
--     nothing changed, as PostgreSQL's ADD COLUMN does: no backfill.
--   * SQLite cannot add a table constraint, so the per-organization key is a
--     unique index under the PostgreSQL constraint's name; both refuse a
--     duplicate (organization_id, fact_seq).
--   * The single-writer IMMEDIATE transaction stands in for PostgreSQL's
--     SELECT ... FOR UPDATE on the cursor row.

ALTER TABLE hv_inference_usage_facts ADD COLUMN fact_seq INTEGER NOT NULL DEFAULT 0
  CONSTRAINT facts_fact_seq_check CHECK (fact_seq >= 1);
CREATE UNIQUE INDEX facts_organization_fact_seq_key
  ON hv_inference_usage_facts (organization_id, fact_seq);

CREATE TABLE hv_inference_fact_seq_cursors (
  organization_id TEXT    NOT NULL CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  next_seq        INTEGER NOT NULL,
  CONSTRAINT fact_seq_cursors_pkey PRIMARY KEY (organization_id),
  CONSTRAINT fact_seq_cursors_next_seq_check CHECK (next_seq >= 1)
) STRICT;
