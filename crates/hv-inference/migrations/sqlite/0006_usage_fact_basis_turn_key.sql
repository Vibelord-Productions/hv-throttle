-- hv-inference store, SQLite edition, migration
-- 0006_usage_fact_basis_turn_key. Paired with
-- postgres/0006_usage_fact_basis_turn_key.sql, which carries the provenance
-- (team wave PR 6, team-prs-5-8.md section 2, "Stores") and the meaning of
-- each column.
--
-- Dialect differences only:
--   * uuid columns are TEXT with an unnamed shape CHECK, as in 0001 to 0005.
--   * ADD COLUMN tests each new CHECK against every existing row; every
--     existing row carries NULL in all five columns, so none can fail.

ALTER TABLE hv_inference_usage_facts ADD COLUMN basis TEXT
  CONSTRAINT facts_basis_check CHECK (basis IN ('overflow_list_price', 'subscription'));
ALTER TABLE hv_inference_usage_facts ADD COLUMN turn_key TEXT;
ALTER TABLE hv_inference_usage_facts ADD COLUMN commission TEXT
  CONSTRAINT facts_commission_check CHECK (length(commission) >= 1);
ALTER TABLE hv_inference_usage_facts ADD COLUMN request_id TEXT
  CHECK (length(request_id) = 36 AND request_id NOT GLOB '*[^0-9a-f-]*');
ALTER TABLE hv_inference_usage_facts ADD COLUMN operation_id TEXT
  CHECK (length(operation_id) = 36 AND operation_id NOT GLOB '*[^0-9a-f-]*');
