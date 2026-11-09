-- hv-inference store, PostgreSQL edition, migration 0008_team_budget_burn.
-- Paired with sqlite/0008_team_budget_burn.sql.
--
-- THE TEAM DAILY BUDGET AUTHORITY (DM-HVI-TEAM-BURN; team wave PR 6,
-- docs/implementation/inference/team-prs-5-8.md section 2, "Admission and
-- money rules" and "Stores"; owner @hypervibe.throttle-runtime, BEY-7684).
-- The team daily budget is the overflow pool's hard cap: the subscription has
-- no micro-dollar cap, and the overflow cap has no row of its own. So there
-- is exactly one row per money domain `(organization_id, pool, kind,
-- utc_day)`, the primary key, and `pool` is only ever `overflow`.
--
-- Money is authority-scoped and non-fungible: one organization's burn never
-- moves another's row, a day never borrows from another day, and a refusal
-- is never repaired from a sibling domain.
--
--   amount_micros: the budget of the day, seeded if absent from the applied
--     settings revision (`settings_revision`, a row of policy_applications,
--     0007). A same-day revision never rewrites it (seed-if-absent, never a
--     mid-day refill); a revision applies to a day whose row it seeds. A
--     revision without a budget seeds 0, so a removed budget expires to zero
--     at the next UTC boundary.
--   burn_micros: the day's cumulative settled spend, moved in the one
--     transaction that writes each settled usage fact (an unknown price
--     settles at the reserved micros, never at zero).
--   held_micros: the reserved micros of calls admitted and not yet settled.
--     Admission refuses before any debit unless burn + held + the call's
--     reservation stays at or under amount. A hold left by a stopped process
--     is booked as burn, conservatively, before that organization's next
--     admission.
--   updated_at: the last write.

CREATE TABLE hv_inference.team_budget_burn (
  organization_id    uuid        NOT NULL,
  pool               text        NOT NULL
    CONSTRAINT team_budget_burn_pool_check CHECK (pool IN ('overflow')),
  kind               text        NOT NULL
    CONSTRAINT team_budget_burn_kind_check CHECK (kind IN ('daily')),
  utc_day            date        NOT NULL,
  amount_micros      bigint      NOT NULL
    CONSTRAINT team_budget_burn_amount_micros_check CHECK (amount_micros >= 0),
  burn_micros        bigint      NOT NULL
    CONSTRAINT team_budget_burn_burn_micros_check CHECK (burn_micros >= 0),
  held_micros        bigint      NOT NULL
    CONSTRAINT team_budget_burn_held_micros_check CHECK (held_micros >= 0),
  settings_revision  bigint      NOT NULL
    CONSTRAINT team_budget_burn_settings_revision_check CHECK (settings_revision >= 0),
  updated_at         timestamptz NOT NULL,
  CONSTRAINT team_budget_burn_pkey PRIMARY KEY (organization_id, pool, kind, utc_day)
);

ALTER TABLE hv_inference.team_budget_burn ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.team_budget_burn FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.team_budget_burn FOR ALL
  USING (organization_id = nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('app.current_org', true), '')::uuid);
