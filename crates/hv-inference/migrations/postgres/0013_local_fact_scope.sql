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

-- The 0004 policy names organization_id, and PostgreSQL refuses to drop a
-- column a policy depends on (2BP01), whether or not row security is enabled.
-- So the policy goes first and is created again on the new shape at the end.
DROP POLICY org_isolation ON hv_inference.fact_seq_cursors;
ALTER TABLE hv_inference.fact_seq_cursors
  DISABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.fact_seq_cursors
  ADD COLUMN scope_key text;
UPDATE hv_inference.fact_seq_cursors
   SET scope_key = organization_id::text;
ALTER TABLE hv_inference.fact_seq_cursors
  ALTER COLUMN scope_key SET NOT NULL;
ALTER TABLE hv_inference.fact_seq_cursors
  DROP CONSTRAINT fact_seq_cursors_pkey;
ALTER TABLE hv_inference.fact_seq_cursors
  DROP COLUMN organization_id;
ALTER TABLE hv_inference.fact_seq_cursors
  ADD CONSTRAINT fact_seq_cursors_pkey PRIMARY KEY (scope_key);
ALTER TABLE hv_inference.fact_seq_cursors
  ADD CONSTRAINT fact_seq_cursors_scope_check
  CHECK (scope_key = 'local' OR scope_key ~ '^[0-9a-f-]{36}$');
ALTER TABLE hv_inference.fact_seq_cursors
  ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.fact_seq_cursors
  FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.fact_seq_cursors FOR ALL
  USING (scope_key = coalesce(nullif(current_setting('app.current_org', true), ''), 'local'))
  WITH CHECK (scope_key = coalesce(nullif(current_setting('app.current_org', true), ''), 'local'));
