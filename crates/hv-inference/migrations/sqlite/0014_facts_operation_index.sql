-- PROVISIONAL 0014: scope and operation lookup for usage reads. Integrate
-- renumbers this pair at composition. This expand step changes no rows.

CREATE INDEX IF NOT EXISTS facts_scope_operation_key
  ON hv_inference_usage_facts (scope_key, operation_id);
