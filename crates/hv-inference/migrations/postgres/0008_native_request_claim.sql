-- CP17 (BEY-7681): immutable identity committed before native dispatch.
-- NULL identifies rows written before this migration or before body decoding.
ALTER TABLE hv_inference.requests ADD COLUMN payload_digest TEXT;
ALTER TABLE hv_inference.requests ADD COLUMN request_class TEXT;
ALTER TABLE hv_inference.requests ADD COLUMN catalog_revision TEXT;
