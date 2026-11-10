-- hv-inference store, PostgreSQL edition, migration 0006_team_budget.
-- Paired with sqlite/0006_team_budget.sql.
--
-- THE TEAM DAILY BUDGET (team wave PR 6; the store owner's spec,
-- docs/implementation/inference/team-prs-5-8.md section 2, "Stores"; owner
-- @hypervibe.throttle-runtime, BEY-7684). PR 6's one migration, at the number
-- the coordinator assigned across the team chain (PR 5 0005, PR 6 0006, PR 7
-- 0007, throttle-platform's usage_facts catalogue validation 0008, PR 8 0009
-- and 0010). Three parts, one transaction: the cost basis, settlement
-- coverage and join keys of a usage fact; the policy application record; and
-- the team budget authority.
--
-- PART 1: six nullable columns on `usage_facts`, no default and no backfill:
-- NULL is "not reported", never a zero.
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
--   settlement_coverage: how much of the fact's valuation is settled
--     (L24 A09/A10): `known` (its cost settled at its basis), `pending` (not
--     settled yet) or `unknown` (it never will be: the price or the attempt
--     record is unknown, so the budget booked the reserved micros). A quota
--     observation is never a valuation: only a conserved allocation is.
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
ALTER TABLE hv_inference.usage_facts
  ADD COLUMN settlement_coverage text
    CONSTRAINT facts_settlement_coverage_check
    CHECK (settlement_coverage IN ('known', 'pending', 'unknown'));

-- PART 2: THE POLICY APPLICATION RECORD (DM-HVI-POLICY-APPLICATION; team wave PR 6,
-- docs/implementation/inference/team-prs-5-8.md section 2, "Authority and
-- identity flow" and "Stores"; owner @hypervibe.throttle-runtime, BEY-7684).
-- hv-inferenced never writes team settings and never changes a budget or a
-- cap on its own. A team settings revision that an owner or admin wrote on
-- hv-service is applied through a recorded proposal/apply pair: the observed
-- revision is recorded here with `applied_at` NULL (a proposal), and applying
-- it sets `applied_at` in the one transaction that seeds the day's budget row
-- from it (`team_budget_burn`, below). Nothing applies without a revision to
-- cite; the human decision happened at the service's write.
--
--   organization_id, settings_revision: the team (the organization) and the
--     revision of its settings document; one row per revision.
--   observed_at, applied_at: when hv-inferenced read the revision, and when
--     it applied it (NULL: a proposal not yet applied).
--   default_model: `inference.team.default_model` at the revision.
--   daily_budget_pool, daily_budget_kind, daily_budget_micros:
--     `inference.team.daily_budget` at the revision, `{pool, kind,
--     amount_micros}`: the overflow pool's daily cap. All three NULL when the
--     revision carries no budget, which expires the budget to zero at the
--     next UTC boundary. The subscription has no micro-dollar cap, so the
--     pool is only ever `overflow`.
--   per_person_concurrency: the settings document's member at the revision
--     (one authority, so no second revision column); NULL when the revision
--     carries no team value and the registered default applies.
--   cap_source: `default`, or `team:<settings_revision>` when the revision
--     carries the per-person cap.
--   source: where the revision came from, `hv_control` (the service's
--     settings store).
--   default_model_refusal: `model_not_in_catalog` when the revision's
--     default model (a catalogue id string, never a model object) is not an
--     id or alias the catalogue lists: a typed refusal recorded on the
--     application, never a silent fallback to the previous or the registered
--     default. The rest of the revision applies.
--   budget_valuation_basis: the basis the budget's micros are valued at,
--     `overflow_list_price` (the overflow lane's list price); NULL exactly
--     when the revision carries no budget (L24 A09/A10).

CREATE TABLE hv_inference.policy_applications (
  organization_id         uuid        NOT NULL,
  settings_revision       bigint      NOT NULL
    CONSTRAINT policy_applications_settings_revision_check CHECK (settings_revision >= 0),
  observed_at             timestamptz NOT NULL,
  applied_at              timestamptz,
  default_model           text
    CONSTRAINT policy_applications_default_model_check CHECK (length(default_model) >= 1),
  daily_budget_pool       text
    CONSTRAINT policy_applications_daily_budget_pool_check
    CHECK (daily_budget_pool IN ('overflow')),
  daily_budget_kind       text
    CONSTRAINT policy_applications_daily_budget_kind_check
    CHECK (daily_budget_kind IN ('daily')),
  daily_budget_micros     bigint
    CONSTRAINT policy_applications_daily_budget_micros_check
    CHECK (daily_budget_micros >= 0),
  per_person_concurrency  integer
    CONSTRAINT policy_applications_per_person_concurrency_check
    CHECK (per_person_concurrency BETWEEN 1 AND 16),
  cap_source              text        NOT NULL,
  source                  text        NOT NULL
    CONSTRAINT policy_applications_source_check CHECK (source IN ('hv_control')),
  default_model_refusal   text
    CONSTRAINT policy_applications_default_model_refusal_check
    CHECK (default_model_refusal IN ('model_not_in_catalog')),
  budget_valuation_basis  text
    CONSTRAINT policy_applications_budget_valuation_basis_check
    CHECK (budget_valuation_basis IN ('overflow_list_price')),
  CONSTRAINT policy_applications_pkey PRIMARY KEY (organization_id, settings_revision),
  CONSTRAINT policy_applications_daily_budget_check
    CHECK ((daily_budget_pool IS NULL) = (daily_budget_kind IS NULL)
           AND (daily_budget_pool IS NULL) = (daily_budget_micros IS NULL)),
  CONSTRAINT policy_applications_cap_source_check
    CHECK ((per_person_concurrency IS NULL AND cap_source = 'default')
           OR (per_person_concurrency IS NOT NULL
               AND cap_source = ('team:' || CAST(settings_revision AS text)))),
  CONSTRAINT policy_applications_applied_check
    CHECK (applied_at IS NULL OR applied_at >= observed_at),
  CONSTRAINT policy_applications_refused_model_check
    CHECK (default_model_refusal IS NULL OR default_model IS NOT NULL),
  CONSTRAINT policy_applications_budget_valuation_check
    CHECK ((budget_valuation_basis IS NULL) = (daily_budget_pool IS NULL))
);

ALTER TABLE hv_inference.policy_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.policy_applications FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.policy_applications FOR ALL
  USING (organization_id = nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('app.current_org', true), '')::uuid);

-- PART 3: THE TEAM DAILY BUDGET AUTHORITY (DM-HVI-TEAM-BURN; team wave PR 6,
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
--     above). A same-day revision never rewrites it (seed-if-absent, never a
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
--   valuation_basis, burn_known_micros, burn_unknown_micros, settled_calls,
--     unknown_calls, pending_calls: the valuation basis and the settlement
--     coverage of the burn (L24 A09/A10). The burn is valued at the overflow
--     lane's list price and conserved across its parts: `burn_micros` is
--     exactly the known costs plus the reserved micros booked for unknown
--     ones (`team_budget_burn_conservation_check`); the calls settled at a
--     known cost, booked as unknown, and still pending (held) are counted.
--     A quota observation (a provider's rate-limit or usage reading) never
--     moves a burn or a hold: only the allocation an admission held and its
--     settlement do.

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
  valuation_basis      text NOT NULL
    CONSTRAINT team_budget_burn_valuation_basis_check
    CHECK (valuation_basis IN ('overflow_list_price')),
  burn_known_micros    bigint NOT NULL,
  burn_unknown_micros  bigint NOT NULL,
  settled_calls        bigint NOT NULL,
  unknown_calls        bigint NOT NULL,
  pending_calls        bigint NOT NULL,
  CONSTRAINT team_budget_burn_parts_check
    CHECK (burn_known_micros >= 0 AND burn_unknown_micros >= 0),
  CONSTRAINT team_budget_burn_calls_check
    CHECK (settled_calls >= 0 AND unknown_calls >= 0 AND pending_calls >= 0),
  CONSTRAINT team_budget_burn_conservation_check
    CHECK (burn_micros = burn_known_micros + burn_unknown_micros),
  CONSTRAINT team_budget_burn_pkey PRIMARY KEY (organization_id, pool, kind, utc_day)
);

ALTER TABLE hv_inference.team_budget_burn ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.team_budget_burn FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.team_budget_burn FOR ALL
  USING (organization_id = nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('app.current_org', true), '')::uuid);

-- PART 4: the budget decision, in the same transaction as its hold.
-- budget_domain is a JSON object encoded as text with pool, kind, utc_day.
ALTER TABLE hv_inference.admissions ADD COLUMN budget_domain TEXT
  CONSTRAINT admissions_budget_domain_check CHECK (length(budget_domain) >= 1);
ALTER TABLE hv_inference.admissions ADD COLUMN reserved_micros bigint
  CONSTRAINT admissions_reserved_micros_check CHECK (reserved_micros >= 0);
ALTER TABLE hv_inference.admissions ADD COLUMN burn_before_micros bigint
  CONSTRAINT admissions_burn_before_micros_check CHECK (burn_before_micros >= 0);
ALTER TABLE hv_inference.admissions ADD COLUMN operation_id uuid
  CONSTRAINT admissions_operation_id_check CHECK (operation_id IS NULL OR operation_id::text <> '');
ALTER TABLE hv_inference.admissions ADD COLUMN catalog_revision text
  CONSTRAINT admissions_catalog_revision_check CHECK (length(catalog_revision) >= 1);
