-- hv-inference store, PostgreSQL edition, migration
-- 0008_usage_facts_catalog_validation. Paired with
-- sqlite/0008_usage_facts_catalog_validation.sql: the same number, the same
-- slug, the same numbered steps in the same order (lockstep), and the parity
-- test (src/store/parity.rs) holds the two to one logical schema.
--
-- CATALOGUE VALIDATION REPLACES THE PROVIDER CHECK (L11 wave 1, lock ruling
-- Q2; BEY-7544, BEY-7571). 0001 closed `provider` to ten labels, a declared
-- deviation from the donor baseline. The vocabulary of providers is the
-- catalogue's, not this table's: the catalogue admits a (provider,
-- served_model) pair at a revision, and the fact records the revision it was
-- admitted against. A label list in a CHECK would refuse a provider the
-- catalogue admits, or admit one it does not.
--
--   Step 1. DROP `facts_provider_check`. `provider` stays nullable text.
--   Step 2. ADD `catalog_revision text NOT NULL`: the hv-contracts
--     `CatalogRevision` (a 52-bit digest) as lower-case hex of its fixed
--     width, 13 digits. Rows that exist before this migration were admitted
--     against no catalogue, so they read the literal sentinel `pre-catalog`.
--     No guessed revision is backfilled. The sentinel is the column's default
--     for this ALTER only, so that existing rows take it ...
--   Step 3. ... and the default is dropped at once, so every new insert must
--     name a revision: an insert that omits it is refused NOT NULL.
--   Step 4. `facts_catalog_revision_check`: the value is exactly 13
--     lower-case hex digits or exactly `pre-catalog`, nothing else. The
--     sentinel never hides a malformed digest: upper case, another width,
--     surrounding whitespace and the empty string are all refused by name.
--
-- Not here: the fail-closed refusal at ingest (a pair the catalogue does not
-- admit is not written, is counted on a typed counter and is surfaced in the
-- daemon's health) is the fact writer's, the runtime lane's. This pair only
-- gives the fact its revision and the reader its two forms
-- (`store::catalog_revision::parse_catalog_revision`).

-- Step 1.
ALTER TABLE hv_inference.usage_facts DROP CONSTRAINT facts_provider_check;

-- Steps 2 and 4: the column, its CHECK, and `pre-catalog` on existing rows.
ALTER TABLE hv_inference.usage_facts
  ADD COLUMN catalog_revision text NOT NULL DEFAULT 'pre-catalog'
    CONSTRAINT facts_catalog_revision_check
    CHECK (catalog_revision ~ '^[0-9a-f]{13}$' OR catalog_revision = 'pre-catalog');

-- Step 3.
ALTER TABLE hv_inference.usage_facts ALTER COLUMN catalog_revision DROP DEFAULT;
