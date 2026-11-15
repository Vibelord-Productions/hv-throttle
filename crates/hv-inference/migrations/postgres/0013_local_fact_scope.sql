-- PROVISIONAL 0013: local fact scope for personal stores. Integrate renumbers
-- this pair at composition. PostgreSQL keeps local facts in the same table;
-- the local profile uses SQLite, while the nullable shape keeps both adapters
-- and the wire projection aligned.

ALTER TABLE hv_inference.usage_facts
  ALTER COLUMN organization_id DROP NOT NULL;
ALTER TABLE hv_inference.usage_facts
  ADD COLUMN scope_key text GENERATED ALWAYS AS
    (coalesce(organization_id::text, 'local')) STORED;
ALTER TABLE hv_inference.usage_facts
  ALTER COLUMN scope_key SET NOT NULL;
ALTER TABLE hv_inference.usage_facts
  ADD CONSTRAINT facts_scope_key_check
  CHECK (scope_key = 'local' OR scope_key ~ '^[0-9a-f-]{36}$');
ALTER TABLE hv_inference.usage_facts
  DROP CONSTRAINT facts_organization_fact_seq_key;
ALTER TABLE hv_inference.usage_facts
  ADD CONSTRAINT facts_scope_fact_seq_key UNIQUE (scope_key, fact_seq);

-- The cursor table is rebuilt, as the SQLite file rebuilds it, so both
-- dialects hold its columns in one order, (scope_key, next_seq): the store's
-- catalogue is one logical catalogue, columns in order. Adding scope_key in
-- place would leave it after next_seq, and dropping organization_id in place
-- is refused while the 0004 policy names it (2BP01).
--
-- Row security is turned off on the old table before the copy: it is forced,
-- so with it on, and no organization set, the copy would move no row and
-- raise no error. The old table's policy is dropped with the table. A rebuild
-- also drops grants: none exists on this table at 0013 (0001 to 0012 grant
-- only on the economics schemas); a later migration that rebuilds a granted
-- table must grant again.
ALTER TABLE hv_inference.fact_seq_cursors
  DISABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.fact_seq_cursors
  RENAME TO fact_seq_cursors_old;
ALTER TABLE hv_inference.fact_seq_cursors_old
  RENAME CONSTRAINT fact_seq_cursors_pkey TO fact_seq_cursors_old_pkey;
CREATE TABLE hv_inference.fact_seq_cursors (
  scope_key text   NOT NULL,
  next_seq  bigint NOT NULL,
  CONSTRAINT fact_seq_cursors_pkey PRIMARY KEY (scope_key),
  CONSTRAINT fact_seq_cursors_next_seq_check CHECK (next_seq >= 1),
  CONSTRAINT fact_seq_cursors_scope_check
    CHECK (scope_key = 'local' OR scope_key ~ '^[0-9a-f-]{36}$')
);
INSERT INTO hv_inference.fact_seq_cursors (scope_key, next_seq)
SELECT organization_id::text, next_seq FROM hv_inference.fact_seq_cursors_old;
DROP TABLE hv_inference.fact_seq_cursors_old;
ALTER TABLE hv_inference.fact_seq_cursors
  ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.fact_seq_cursors
  FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.fact_seq_cursors FOR ALL
  USING (scope_key = coalesce(nullif(current_setting('app.current_org', true), ''), 'local'))
  WITH CHECK (scope_key = coalesce(nullif(current_setting('app.current_org', true), ''), 'local'));
