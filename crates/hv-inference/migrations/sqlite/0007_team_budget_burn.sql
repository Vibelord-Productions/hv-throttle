-- hv-inference store, SQLite edition, migration 0007_team_budget_burn.
-- Paired with postgres/0007_team_budget_burn.sql, which carries the
-- provenance (team wave PR 6, team-prs-5-8.md section 2) and the meaning of
-- each column.
--
-- Dialect differences only:
--   * uuid columns are TEXT with an unnamed shape CHECK, a UTC day is TEXT
--     YYYY-MM-DD, and timestamptz is INTEGER microseconds since the epoch, as
--     in 0001 to 0006.
--   * The single writer's IMMEDIATE transaction stands in for PostgreSQL's
--     SELECT ... FOR UPDATE on the domain's row.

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
