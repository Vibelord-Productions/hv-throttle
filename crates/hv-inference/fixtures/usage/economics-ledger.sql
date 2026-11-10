-- Test-only ledger relations for applying 0010 on a throwaway parity database.
-- The donor owns their production migrations. No monetary state is imported.
CREATE SCHEMA economics;
CREATE TABLE economics.entitlements (id uuid, organization_id uuid, provider text, account_id uuid, effective tstzrange);
CREATE TABLE economics.entitlement_aliases (id uuid, entitlement_id uuid, organization_id uuid, machine_id uuid, alias_account_id uuid, confirmed boolean);
CREATE TABLE economics.service_periods (id uuid, organization_id uuid, entitlement_id uuid, period tstzrange, currency text);
CREATE TABLE economics.fee_components (id uuid, organization_id uuid, service_period_id uuid, kind text, amount numeric, currency text);
CREATE TABLE economics.segments (id uuid, organization_id uuid, account_id uuid, slot text, provider text, opened_at timestamptz, closed_at timestamptz, superseded_by uuid);
CREATE TABLE economics.calibration_results (id uuid, organization_id uuid, segment_id uuid, estimator_version text, window_slot text, token_class text, publication_state text, estimate numeric, lower numeric, upper numeric, superseded_by uuid);
DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY['entitlements', 'entitlement_aliases', 'service_periods', 'fee_components', 'segments', 'calibration_results'] LOOP
    EXECUTE format('ALTER TABLE economics.%I ENABLE ROW LEVEL SECURITY', relation);
    EXECUTE format('ALTER TABLE economics.%I FORCE ROW LEVEL SECURITY', relation);
    EXECUTE format('CREATE POLICY org_isolation ON economics.%I USING (organization_id = nullif(current_setting(''app.current_org'', true), '''')::uuid)', relation);
  END LOOP;
END $$;
