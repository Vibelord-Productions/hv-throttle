-- hv-inference store, PostgreSQL edition, migration 0010_economics_read_views.
-- Paired with sqlite/0010_economics_read_views.sql, which creates nothing.
--
-- THROTTLE'S ECONOMICS LEDGER, READ THROUGH A READ-ONLY ROLE (team wave PR 8,
-- Linear BEY-7686; spec section 4, "Stores"; the coordinator's amended ruling,
-- option 1). The fee figure and its period that the allocated-fee basis needs
-- live in the economics ledger's tables of the donor chain (0056
-- economics.entitlements, entitlement_aliases, service_periods,
-- fee_components; 0058 economics.segments and calibration_results, whose
-- published coefficients split a shared meter interval). After the move they
-- are Throttle's, so this is an owner migration in Throttle's own chain, not a
-- cross-store read. On a team or hosted server the hv_inference schema lives
-- in the database that carries the donor chain; this migration refuses (the
-- views cannot be created) where the economics relations are absent.
--
--   * One role, hv_inference_economics_reader: NOLOGIN NOSUPERUSER
--     NOBYPASSRLS. It is never granted BYPASSRLS, and the block below refuses
--     a pre-existing role that carries BYPASSRLS, SUPERUSER or LOGIN. hv-inferenced
--     reads the ledger with SET LOCAL ROLE to it, inside a transaction that
--     sets app.current_org; the deployment makes hv-inferenced's login role a
--     member (no grant of membership is made here).
--   * One schema, hv_inference_economics, outside the hv_inference schema the
--     parity catalogue pins, holding six views, one per base table. Each view is
--     security_invoker, so the base tables' own row-level security
--     (org_isolation on app.current_org, FORCE) is evaluated as the reader: the
--     organization scope is the ledger's RLS, and a reader with BYPASSRLS would
--     see every organization, which is why it never has it. security_barrier
--     keeps a caller's predicate from running before that filter.
--   * Grants are SELECT only: on the six views, and on exactly the base-table
--     columns the views read (security_invoker checks the reader's own
--     privileges on the base tables). No INSERT, UPDATE, DELETE or TRUNCATE,
--     and nothing on any other relation.
--
-- The HTTP routes of the ledger stay HumanOnly for people; hv-inferenced never
-- writes the ledger. The donor chain itself is not edited.

CREATE SCHEMA hv_inference_economics;

DO $$
DECLARE
  role_row record;
BEGIN
  -- Idempotent against a concurrent creator on the same server, as the donor
  -- chain's 0001 creates its roles.
  BEGIN
    CREATE ROLE hv_inference_economics_reader NOLOGIN NOSUPERUSER NOBYPASSRLS;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
  END;
  SELECT rolname, rolbypassrls, rolsuper, rolcanlogin INTO role_row
    FROM pg_roles WHERE rolname = 'hv_inference_economics_reader';
  IF role_row.rolbypassrls OR role_row.rolsuper OR role_row.rolcanlogin THEN
    RAISE EXCEPTION
      'role % must be NOLOGIN NOSUPERUSER NOBYPASSRLS: the economics ledger is read under its row level security',
      role_row.rolname;
  END IF;
END
$$;

CREATE VIEW hv_inference_economics.entitlements
  WITH (security_invoker = true, security_barrier = true) AS
  SELECT id, organization_id, provider::text AS provider, account_id,
         lower(effective) AS effective_from, upper(effective) AS effective_to
    FROM economics.entitlements;

CREATE VIEW hv_inference_economics.entitlement_aliases
  WITH (security_invoker = true, security_barrier = true) AS
  SELECT id, entitlement_id, organization_id, machine_id, alias_account_id, confirmed
    FROM economics.entitlement_aliases;

CREATE VIEW hv_inference_economics.service_periods
  WITH (security_invoker = true, security_barrier = true) AS
  SELECT id, organization_id, entitlement_id,
         lower(period) AS period_from, upper(period) AS period_to, currency::text AS currency
    FROM economics.service_periods;

CREATE VIEW hv_inference_economics.fee_components
  WITH (security_invoker = true, security_barrier = true) AS
  SELECT id, organization_id, service_period_id, kind, amount, currency::text AS currency
    FROM economics.fee_components;

CREATE VIEW hv_inference_economics.segments
  WITH (security_invoker = true, security_barrier = true) AS
  SELECT id, organization_id, account_id, slot, provider, opened_at, closed_at, superseded_by
    FROM economics.segments;

CREATE VIEW hv_inference_economics.calibration_results
  WITH (security_invoker = true, security_barrier = true) AS
  SELECT id, organization_id, segment_id, estimator_version, window_slot, token_class,
         publication_state, estimate, lower, upper, superseded_by
    FROM economics.calibration_results;

GRANT USAGE ON SCHEMA hv_inference_economics TO hv_inference_economics_reader;
GRANT SELECT ON hv_inference_economics.entitlements, hv_inference_economics.entitlement_aliases,
  hv_inference_economics.service_periods, hv_inference_economics.fee_components,
  hv_inference_economics.segments, hv_inference_economics.calibration_results
  TO hv_inference_economics_reader;

GRANT USAGE ON SCHEMA economics TO hv_inference_economics_reader;
GRANT SELECT (id, organization_id, provider, account_id, effective)
  ON economics.entitlements TO hv_inference_economics_reader;
GRANT SELECT (id, entitlement_id, organization_id, machine_id, alias_account_id, confirmed)
  ON economics.entitlement_aliases TO hv_inference_economics_reader;
GRANT SELECT (id, organization_id, entitlement_id, period, currency)
  ON economics.service_periods TO hv_inference_economics_reader;
GRANT SELECT (id, organization_id, service_period_id, kind, amount, currency)
  ON economics.fee_components TO hv_inference_economics_reader;
GRANT SELECT (id, organization_id, account_id, slot, provider, opened_at, closed_at, superseded_by)
  ON economics.segments TO hv_inference_economics_reader;
GRANT SELECT (id, organization_id, segment_id, estimator_version, window_slot, token_class,
              publication_state, estimate, lower, upper, superseded_by)
  ON economics.calibration_results TO hv_inference_economics_reader;
