-- hv-inference store, PostgreSQL edition, migration
-- 0017_requests_campaign_trial. Paired with
-- sqlite/0017_requests_campaign_trial.sql: the same number, the same slug and
-- the same logical changes (lockstep), and the parity test
-- (src/store/parity.rs) holds the two to one logical schema.
--
-- THE REQUEST RECORD ADMITS A CAMPAIGN TRIAL'S MACHINE STAMP (VIBE-3730, the
-- benchmark campaign; owner @hypervibe.throttle-runtime; the path's owner
-- @bw-tools.throttle-platform gives its yes by blob). 0005 closed the request
-- record to person sessions: `session_method` to browser_pkce, web_pkce and
-- device_code, and `principal_kind` and `actor_kind` to person. The
-- session-introspection contract now carries one more live session, the
-- campaign trial (hv-contracts `SessionMethod::CampaignTrial`, wire word
-- `campaign_trial`): a per-trial session of a dedicated campaign principal,
-- which is a machine and never a person. The remote gate records every
-- request with its session's stamp before it dispatches, so until this pair
-- a trial's request could not be recorded at all.
--
--   Step 1. DROP `requests_principal_kind_check`,
--     `requests_session_method_check` and `requests_actor_kind_check`.
--   Step 2. In their places, under new names (a name is pinned to the pair
--     that declares it): `requests_principal_kinds_check` (person, machine),
--     `requests_session_methods_check` (the three person methods and
--     `campaign_trial`), `requests_actor_kinds_check` (person, machine).
--     `machine_standing` and `device_token` stay refused: no such session
--     reaches the inference path.
--   Step 3. `requests_trial_machine_check`, ONE row CHECK that ties the three
--     columns: the method is `campaign_trial` exactly when the actor kind is
--     `machine`, and exactly when the principal kind is `machine`. Wider sets
--     alone would also admit a person's session stamped as a machine and a
--     trial stamped as a person. The comparison is null-safe (`IS NOT
--     DISTINCT FROM`), so a NULL kind beside `campaign_trial` is refused, and
--     a row with no stamp at all (refused before any identity, or the local
--     socket's row) stands.
--
-- Every row that exists before this migration has a person's method or none,
-- and a person's kinds or none, so each new CHECK validates the table as it
-- is added. Row-level security, the policy and the indexes are untouched.
--
-- Not here: which routes a campaign trial may call, its spend ceiling and its
-- model are the team gate's (hv-inferenced, the runtime lane). This pair only
-- lets the record say what the gate admitted or refused.

-- Step 1.
ALTER TABLE hv_inference.requests DROP CONSTRAINT requests_principal_kind_check;
ALTER TABLE hv_inference.requests DROP CONSTRAINT requests_session_method_check;
ALTER TABLE hv_inference.requests DROP CONSTRAINT requests_actor_kind_check;

-- Step 2.
ALTER TABLE hv_inference.requests
  ADD CONSTRAINT requests_principal_kinds_check
  CHECK (principal_kind IN ('person', 'machine'));
ALTER TABLE hv_inference.requests
  ADD CONSTRAINT requests_session_methods_check
  CHECK (session_method IN ('browser_pkce', 'web_pkce', 'device_code', 'campaign_trial'));
ALTER TABLE hv_inference.requests
  ADD CONSTRAINT requests_actor_kinds_check
  CHECK (actor_kind IN ('person', 'machine'));

-- Step 3.
ALTER TABLE hv_inference.requests
  ADD CONSTRAINT requests_trial_machine_check
  CHECK ((session_method IS NOT DISTINCT FROM 'campaign_trial')
           = (actor_kind IS NOT DISTINCT FROM 'machine')
         AND (session_method IS NOT DISTINCT FROM 'campaign_trial')
           = (principal_kind IS NOT DISTINCT FROM 'machine'));
