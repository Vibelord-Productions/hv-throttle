-- hv-inference store, SQLite edition, migration 0006_team_budget. Paired
-- with postgres/0006_team_budget.sql, which carries the provenance (team wave
-- PR 6, team-prs-5-8.md section 2, "Stores"; the coordinator's chain
-- assignment) and the meaning of each column.
--
-- Dialect differences only:
--   * uuid columns are TEXT with an unnamed shape CHECK, a UTC day is TEXT
--     YYYY-MM-DD, and timestamptz is INTEGER microseconds since the epoch, as
--     in 0001 to 0004.
--   * ADD COLUMN tests each new CHECK against every existing row; every
--     existing row carries NULL in all six new fact columns, so none can fail.
--   * SQLite has no row-level security: one person owns the file, and every
--     read binds the organization.
--   * The single writer's IMMEDIATE transaction stands in for PostgreSQL's
--     SELECT ... FOR UPDATE on the budget domain's row.

-- PART 1: the usage fact's cost basis, settlement coverage and join keys.
ALTER TABLE hv_inference_usage_facts ADD COLUMN basis TEXT
  CONSTRAINT facts_basis_check CHECK (basis IN ('overflow_list_price', 'subscription'));
ALTER TABLE hv_inference_usage_facts ADD COLUMN turn_key TEXT;
ALTER TABLE hv_inference_usage_facts ADD COLUMN commission TEXT
  CONSTRAINT facts_commission_check CHECK (length(commission) >= 1);
ALTER TABLE hv_inference_usage_facts ADD COLUMN request_id TEXT
  CHECK (length(request_id) = 36 AND request_id NOT GLOB '*[^0-9a-f-]*');
ALTER TABLE hv_inference_usage_facts ADD COLUMN operation_id TEXT
  CHECK (length(operation_id) = 36 AND operation_id NOT GLOB '*[^0-9a-f-]*');
ALTER TABLE hv_inference_usage_facts ADD COLUMN settlement_coverage TEXT
  CONSTRAINT facts_settlement_coverage_check
  CHECK (settlement_coverage IN ('known', 'pending', 'unknown'));

-- PART 2: the policy application record.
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

-- PART 3: the team budget authority.
CREATE TABLE hv_inference_team_budget_burn (
  organization_id    TEXT    NOT NULL CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  pool               TEXT    NOT NULL
    CONSTRAINT team_budget_burn_pool_check CHECK (pool IN ('overflow')),
  kind               TEXT    NOT NULL
    CONSTRAINT team_budget_burn_kind_check CHECK (kind IN ('daily')),
  utc_day            TEXT    NOT NULL CHECK (length(utc_day) = 10 AND utc_day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
  amount_micros      INTEGER NOT NULL
    CONSTRAINT team_budget_burn_amount_micros_check CHECK (amount_micros >= 0),
  burn_micros        INTEGER NOT NULL
    CONSTRAINT team_budget_burn_burn_micros_check CHECK (burn_micros >= 0),
  held_micros        INTEGER NOT NULL
    CONSTRAINT team_budget_burn_held_micros_check CHECK (held_micros >= 0),
  settings_revision  INTEGER NOT NULL
    CONSTRAINT team_budget_burn_settings_revision_check CHECK (settings_revision >= 0),
  updated_at         INTEGER NOT NULL,
  valuation_basis      TEXT NOT NULL
    CONSTRAINT team_budget_burn_valuation_basis_check
    CHECK (valuation_basis IN ('overflow_list_price')),
  burn_known_micros    INTEGER NOT NULL,
  burn_unknown_micros  INTEGER NOT NULL,
  settled_calls        INTEGER NOT NULL,
  unknown_calls        INTEGER NOT NULL,
  pending_calls        INTEGER NOT NULL,
  CONSTRAINT team_budget_burn_parts_check
    CHECK (burn_known_micros >= 0 AND burn_unknown_micros >= 0),
  CONSTRAINT team_budget_burn_calls_check
    CHECK (settled_calls >= 0 AND unknown_calls >= 0 AND pending_calls >= 0),
  CONSTRAINT team_budget_burn_conservation_check
    CHECK (burn_micros = burn_known_micros + burn_unknown_micros),
  CONSTRAINT team_budget_burn_pkey PRIMARY KEY (organization_id, pool, kind, utc_day)
) STRICT;

-- PART 4: the budget decision, in the same transaction as its hold.
-- budget_domain is a JSON object encoded as text with pool, kind, utc_day.
ALTER TABLE hv_inference_admissions ADD COLUMN budget_domain TEXT
  CONSTRAINT admissions_budget_domain_check CHECK (length(budget_domain) >= 1);
ALTER TABLE hv_inference_admissions ADD COLUMN reserved_micros INTEGER
  CONSTRAINT admissions_reserved_micros_check CHECK (reserved_micros >= 0);
ALTER TABLE hv_inference_admissions ADD COLUMN burn_before_micros INTEGER
  CONSTRAINT admissions_burn_before_micros_check CHECK (burn_before_micros >= 0);
ALTER TABLE hv_inference_admissions ADD COLUMN operation_id TEXT
  CONSTRAINT admissions_operation_id_check
  CHECK (length(operation_id) = 36 AND operation_id NOT GLOB '*[^0-9a-f-]*');
ALTER TABLE hv_inference_admissions ADD COLUMN catalog_revision TEXT
  CONSTRAINT admissions_catalog_revision_check CHECK (length(catalog_revision) >= 1);
