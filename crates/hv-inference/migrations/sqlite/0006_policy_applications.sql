-- hv-inference store, SQLite edition, migration 0006_policy_applications.
-- Paired with postgres/0006_policy_applications.sql, which carries the
-- provenance (team wave PR 6, team-prs-5-8.md section 2) and the meaning of
-- each column.
--
-- Dialect differences only:
--   * uuid columns are TEXT with an unnamed shape CHECK, and timestamptz is
--     INTEGER microseconds since the epoch, as in 0001 to 0005.
--   * SQLite has no row-level security: one person owns the file, and every
--     read binds the organization.

CREATE TABLE hv_inference_policy_applications (
  organization_id         TEXT    NOT NULL CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  settings_revision       INTEGER NOT NULL
    CONSTRAINT policy_applications_settings_revision_check CHECK (settings_revision >= 0),
  observed_at             INTEGER NOT NULL,
  applied_at              INTEGER,
  default_model           TEXT
    CONSTRAINT policy_applications_default_model_check CHECK (length(default_model) >= 1),
  daily_budget_pool       TEXT
    CONSTRAINT policy_applications_daily_budget_pool_check
    CHECK (daily_budget_pool IN ('overflow')),
  daily_budget_kind       TEXT
    CONSTRAINT policy_applications_daily_budget_kind_check
    CHECK (daily_budget_kind IN ('daily')),
  daily_budget_micros     INTEGER
    CONSTRAINT policy_applications_daily_budget_micros_check
    CHECK (daily_budget_micros >= 0),
  per_person_concurrency  INTEGER
    CONSTRAINT policy_applications_per_person_concurrency_check
    CHECK (per_person_concurrency BETWEEN 1 AND 16),
  cap_source              TEXT    NOT NULL,
  source                  TEXT    NOT NULL
    CONSTRAINT policy_applications_source_check CHECK (source IN ('hv_control')),
  default_model_refusal   TEXT
    CONSTRAINT policy_applications_default_model_refusal_check
    CHECK (default_model_refusal IN ('model_not_in_catalog')),
  budget_valuation_basis  TEXT
    CONSTRAINT policy_applications_budget_valuation_basis_check
    CHECK (budget_valuation_basis IN ('overflow_list_price')),
  CONSTRAINT policy_applications_pkey PRIMARY KEY (organization_id, settings_revision),
  CONSTRAINT policy_applications_daily_budget_check
    CHECK ((daily_budget_pool IS NULL) = (daily_budget_kind IS NULL)
           AND (daily_budget_pool IS NULL) = (daily_budget_micros IS NULL)),
  CONSTRAINT policy_applications_cap_source_check
    CHECK ((per_person_concurrency IS NULL AND cap_source = 'default')
           OR (per_person_concurrency IS NOT NULL
               AND cap_source = ('team:' || CAST(settings_revision AS TEXT)))),
  CONSTRAINT policy_applications_applied_check
    CHECK (applied_at IS NULL OR applied_at >= observed_at),
  CONSTRAINT policy_applications_refused_model_check
    CHECK (default_model_refusal IS NULL OR default_model IS NOT NULL),
  CONSTRAINT policy_applications_budget_valuation_check
    CHECK ((budget_valuation_basis IS NULL) = (daily_budget_pool IS NULL))
) STRICT;
