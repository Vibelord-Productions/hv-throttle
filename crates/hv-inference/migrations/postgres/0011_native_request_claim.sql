-- CP17 (BEY-7681): immutable identity committed before native dispatch.
-- NULL identifies rows written before this migration or before body decoding.
ALTER TABLE hv_inference.requests ADD COLUMN payload_digest TEXT;
ALTER TABLE hv_inference.requests ADD COLUMN request_class TEXT;
ALTER TABLE hv_inference.requests ADD COLUMN catalog_revision TEXT;
-- Admission evidence is not custody. NULL means a claimed effect is unknown
-- or running; only a confirmed terminal outcome releases its unique slot.
ALTER TABLE hv_inference.requests ADD COLUMN outcome TEXT
  CONSTRAINT requests_outcome_check CHECK (outcome IN ('admitted', 'terminal'));
CREATE UNIQUE INDEX requests_live_operation_key
  ON hv_inference.requests (organization_id, operation_id)
  WHERE route = 'served' AND outcome IS NULL AND payload_digest IS NOT NULL;
-- SQL unique keys treat NULL organizations as distinct. Just me has no org.
CREATE UNIQUE INDEX requests_live_local_operation_key
  ON hv_inference.requests (operation_id)
  WHERE organization_id IS NULL AND route = 'served'
    AND outcome IS NULL AND payload_digest IS NOT NULL;
