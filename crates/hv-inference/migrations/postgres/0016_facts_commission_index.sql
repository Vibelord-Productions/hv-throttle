-- PROVISIONAL (J13): per-commission run-budget attribution.
ALTER TABLE hv_inference.usage_facts ADD COLUMN commission_id TEXT
  CONSTRAINT facts_commission_id_check CHECK (commission_id IS NULL OR length(commission_id) <= 128);
CREATE INDEX facts_scope_commission_key
  ON hv_inference.usage_facts (scope_key, commission_id);
