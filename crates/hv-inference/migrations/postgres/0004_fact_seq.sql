-- hv-inference store, PostgreSQL edition, migration 0004_fact_seq. Paired
-- with sqlite/0004_fact_seq.sql.
--
-- THE PER-ORGANIZATION FACT WATERMARK (the store owner's team wave spec,
-- bwllaming/hypervibe#205, docs/implementation/inference/team-prs-5-8.md
-- section 4, "The R5 join across both stores", and section 4.9's P5 question;
-- added to this PR by the coordinator, 8 November 2026). `usage_facts` carries
-- a monotonic `fact_seq` per organization, and a reader states the `fact_seq`
-- it read up to: a receipt records `facts_seen_through`, a request with no
-- fact at or below that watermark shows `cost: pending`, and a watermark that
-- moves backwards is refused as a store inconsistency.
--
--   fact_seq: bigint NOT NULL, at least 1, unique per organization
--     (`facts_organization_fact_seq_key`). The store assigns it; a producer
--     never sends it.
--   hv_inference.fact_seq_cursors(organization_id, next_seq): the next value to
--     assign for each organization. The owner store's insert transaction
--     takes the cursor row with SELECT ... FOR UPDATE, assigns
--     next_seq .. next_seq + n - 1 to its n facts and writes next_seq + n
--     back, so concurrent writers of one organization serialize on that row
--     and a refused transaction burns no number. A per-organization database
--     sequence is not used: SQLite has none, and parity must hold on both
--     adapters. If the lock were skipped, two writers would read the same
--     cursor and the second insert would be refused by the unique key, never
--     stored twice.
--
-- 0001 stays without the column (exact parity with the donor shape). NO
-- BACKFILL: the store starts empty, so ADD COLUMN ... NOT NULL with no default
-- succeeds; a store that already holds facts refuses here (23502) with nothing
-- changed. No producer writes to this store yet.
--
-- Not here: `team_budget_burn` and `policy_applications` are PR 6's
-- migrations on top of this chain (spec section 2, "Stores", and 2.9).

ALTER TABLE hv_inference.usage_facts
  ADD COLUMN fact_seq bigint NOT NULL
    CONSTRAINT facts_fact_seq_check CHECK (fact_seq >= 1);
ALTER TABLE hv_inference.usage_facts
  ADD CONSTRAINT facts_organization_fact_seq_key UNIQUE (organization_id, fact_seq);

CREATE TABLE hv_inference.fact_seq_cursors (
  organization_id uuid   NOT NULL,
  next_seq        bigint NOT NULL,
  CONSTRAINT fact_seq_cursors_pkey PRIMARY KEY (organization_id),
  CONSTRAINT fact_seq_cursors_next_seq_check CHECK (next_seq >= 1)
);

ALTER TABLE hv_inference.fact_seq_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.fact_seq_cursors FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.fact_seq_cursors FOR ALL
  USING (organization_id = nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('app.current_org', true), '')::uuid);
