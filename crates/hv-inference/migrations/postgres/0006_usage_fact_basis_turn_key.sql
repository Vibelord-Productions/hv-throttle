-- hv-inference store, PostgreSQL edition, migration
-- 0006_usage_fact_basis_turn_key. Paired with
-- sqlite/0006_usage_fact_basis_turn_key.sql.
--
-- THE FACT'S COST BASIS AND ITS JOIN KEYS (team wave PR 6, the team daily
-- budget; the store owner's spec, docs/implementation/inference/team-prs-5-8.md
-- section 2, "Stores"; owner @hypervibe.throttle-runtime, BEY-7684). PR 6's
-- first migration, the next free number in the one forward-only
-- `hv_inference` chain when PR 6 opened: 0001 to 0004 are the store chain's
-- and 0005 is PR 5's request record. Every column is nullable with no
-- default and no backfill: NULL is "not reported", never a zero.
--
--   basis: the cost basis of a settled fact, `overflow_list_price` (an
--     attempt served on the API-key overflow lane, priced at list) or
--     `subscription` (served on the subscription, which has no per-request
--     cost). NULL when the edge could not tell, so the cost is unknown and
--     never read as free.
--   turn_key: the engine's turn id (`Attribution.turn_key`). Display and
--     grouping only; never a join key (the coordinator's join-key ruling:
--     the R5 receipt joins on `operation_id`, refined by `request_id`).
--   commission: the Work commission the turn ran under
--     (`Attribution.commission`, an additive hv-contracts member that lands
--     with Rocket!'s E1b). It scopes the R5 read; NULL outside a commission,
--     and NULL until the port carries the member. Never an attempt id.
--   request_id: Throttle's request id, the `InferenceOutcome.request_id` the
--     call echoes and the remote request record's key (DM-HVI-REQUEST).
--   operation_id: the engine's operation id, stable across retries: the R5
--     join key.
--
-- A fact the team server writes carries both join keys; no CHECK demands
-- them, because a fact from another producer may predate them. The R5 read's
-- index belongs to the team usage read route (PR 8), which reads them.

ALTER TABLE hv_inference.usage_facts
  ADD COLUMN basis text
    CONSTRAINT facts_basis_check CHECK (basis IN ('overflow_list_price', 'subscription'));
ALTER TABLE hv_inference.usage_facts ADD COLUMN turn_key text;
ALTER TABLE hv_inference.usage_facts
  ADD COLUMN commission text
    CONSTRAINT facts_commission_check CHECK (length(commission) >= 1);
ALTER TABLE hv_inference.usage_facts ADD COLUMN request_id uuid;
ALTER TABLE hv_inference.usage_facts ADD COLUMN operation_id uuid;
