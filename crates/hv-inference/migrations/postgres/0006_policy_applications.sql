-- hv-inference store, PostgreSQL edition, migration 0006_policy_applications.
-- Paired with sqlite/0006_policy_applications.sql.
--
-- THE POLICY APPLICATION RECORD (DM-HVI-POLICY-APPLICATION; team wave PR 6,
-- docs/implementation/inference/team-prs-5-8.md section 2, "Authority and
-- identity flow" and "Stores"; owner @hypervibe.throttle-runtime, BEY-7684).
-- hv-inferenced never writes team settings and never changes a budget or a
-- cap on its own. A team settings revision that an owner or admin wrote on
-- hv-service is applied through a recorded proposal/apply pair: the observed
-- revision is recorded here with `applied_at` NULL (a proposal), and applying
-- it sets `applied_at` in the one transaction that seeds the day's budget row
-- from it (`team_budget_burn`, 0007). Nothing applies without a revision to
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
