-- hv-inference store, PostgreSQL edition, migration 0005_remote_requests.
-- Paired with sqlite/0005_remote_requests.sql.
--
-- THE REQUEST RECORD AND THE INTROSPECTION VERDICT (team wave PR 5, the
-- remote path of hv-inferenced on the team server; the store owner's spec,
-- docs/implementation/inference/team-prs-5-8.md section 1, "Stores"; owner
-- @hypervibe.throttle-runtime, BEY-7457). The next free number in the one
-- forward-only `hv_inference` chain when PR 5 opened (0001 to 0004 are the
-- store chain's).
--
--   requests (DM-HVI-REQUEST): one row per request that reached the remote
--     listener, served or refused. `request_id` is Throttle's, the
--     `InferenceOutcome.request_id` the served call echoes; `operation_id` is
--     the engine's, stable across retries, and is the join key (the merged
--     run_receipt join of bwllaming/hypervibe#196), so a retried operation
--     has one `operation_id` and one `request_id` per attempt. It is NULL only
--     for a request refused before its body was read. The stamp comes from
--     the session introspection only: `principal_*`, `organization_id`,
--     `machine_id`, `session_method`, `role` and `actor_*` are the live
--     answer's; `key_thumbprint` is the RFC 7638 thumbprint of the key whose
--     DPoP proof hv-inferenced verified. No session id, bearer or proof is
--     ever stored. `lane` and `attribution` are the caller's claims, recorded
--     beside the stamp and never as authority. `capacity_cause` and
--     `capacity_scope` are the closed cause and scope of a `Capacity`
--     refusal, as the port's variant carries them (bwllaming/hypervibe#255);
--     `settings_revision` is the team settings revision whose
--     `per_person_concurrency` admitted or refused the call.
--   introspection_verdicts (DM-HVI-INTROSPECTION): one row per request that
--     asked the session-introspection socket: `live`, one of the seven
--     merged reasons, or `unreachable` when no answer came. `unavailable`
--     (the service answered that the platform could not) and `unreachable`
--     stay apart. A request refused at hv-inferenced's own proof check never
--     asks and has no row here.
--   admissions (DM-HVI-ADMISSION, the per-person cap's columns): one row per
--     request the per-person limiter refused (coordinator ruling: PR 5 owns
--     the limiter and writes its admission-refusal rows; PR 6 owns the budget
--     authority and adds the budget domain's columns, `budget_domain`,
--     `reserved_micros` and `burn_before_micros`, in its own migration).
--     `refused_cap` is the cap reached at the team settings revision
--     (`cap_source` `team:<revision>` for the team's value, `default` for the
--     registered default); `refused_unknown_revision` is no revision applied
--     (cause `pool`, scope `team`, the closed detail
--     `settings_revision_missing`). `retry_after_ms` is set only when known.
--
-- Row-level security reads `app.current_org` as the other tables do, with
-- NULL-safe equality: a row refused before any identity was known has no
-- organization and is visible only to the daemon's own unscoped
-- transactions, never to an organization's reader.

CREATE TABLE hv_inference.requests (
  request_id         uuid        NOT NULL,
  operation_id       uuid,
  received_at        timestamptz NOT NULL,
  ingress            text        NOT NULL
    CONSTRAINT requests_ingress_check CHECK (ingress IN ('uds', 'remote')),
  route              text        NOT NULL
    CONSTRAINT requests_route_check CHECK (route IN ('served', 'refused')),
  refusal            text,
  principal_kind     text
    CONSTRAINT requests_principal_kind_check CHECK (principal_kind IN ('person')),
  principal_id       text,
  organization_id    uuid,
  machine_id         text,
  session_method     text
    CONSTRAINT requests_session_method_check
    CHECK (session_method IN ('browser_pkce', 'web_pkce', 'device_code')),
  key_thumbprint     text
    CONSTRAINT requests_key_thumbprint_check CHECK (length(key_thumbprint) = 43),
  actor_kind         text
    CONSTRAINT requests_actor_kind_check CHECK (actor_kind IN ('person')),
  actor_id           text,
  role               text
    CONSTRAINT requests_role_check CHECK (role IN ('member', 'admin', 'owner')),
  lane               text,
  attribution        text,
  settings_revision  bigint,
  capacity_cause     text
    CONSTRAINT requests_capacity_cause_check
    CHECK (capacity_cause IN ('pool', 'concurrency', 'budget')),
  capacity_scope     text
    CONSTRAINT requests_capacity_scope_check CHECK (capacity_scope IN ('team', 'person')),
  CONSTRAINT requests_pkey PRIMARY KEY (request_id),
  CONSTRAINT requests_refusal_check CHECK ((route = 'served') = (refusal IS NULL)),
  CONSTRAINT requests_actor_check CHECK ((actor_kind IS NULL) = (actor_id IS NULL)),
  CONSTRAINT requests_capacity_pair_check
    CHECK ((capacity_cause IS NULL) = (capacity_scope IS NULL)),
  CONSTRAINT requests_remote_stamp_check
    CHECK (route <> 'served' OR ingress <> 'remote'
           OR (principal_id IS NOT NULL AND organization_id IS NOT NULL
               AND key_thumbprint IS NOT NULL AND actor_id IS NOT NULL))
);

CREATE INDEX requests_operation_ix ON hv_inference.requests (operation_id);
CREATE INDEX requests_organization_received_ix
  ON hv_inference.requests (organization_id, received_at);

CREATE TABLE hv_inference.introspection_verdicts (
  request_id       uuid   NOT NULL,
  organization_id  uuid,
  verdict          text   NOT NULL
    CONSTRAINT introspection_verdicts_verdict_check
    CHECK (verdict IN ('live', 'not_live', 'scoped_session', 'peer_refused', 'busy',
                       'too_large', 'malformed', 'unavailable', 'unreachable')),
  answered_ms      bigint NOT NULL
    CONSTRAINT introspection_verdicts_answered_ms_check CHECK (answered_ms >= 0),
  CONSTRAINT introspection_verdicts_pkey PRIMARY KEY (request_id)
);

CREATE TABLE hv_inference.admissions (
  request_id        uuid    NOT NULL,
  organization_id   uuid    NOT NULL,
  principal_id      text    NOT NULL,
  in_flight_before  integer
    CONSTRAINT admissions_in_flight_before_check CHECK (in_flight_before >= 0),
  cap               integer
    CONSTRAINT admissions_cap_check CHECK (cap >= 1),
  cap_source        text
    CONSTRAINT admissions_cap_source_check CHECK (cap_source = 'default' OR cap_source LIKE 'team:%'),
  verdict           text    NOT NULL
    CONSTRAINT admissions_verdict_check
    CHECK (verdict IN ('admitted', 'refused_cap', 'refused_budget', 'refused_unknown_revision')),
  cause             text
    CONSTRAINT admissions_cause_check CHECK (cause IN ('pool', 'concurrency', 'budget')),
  scope             text
    CONSTRAINT admissions_scope_check CHECK (scope IN ('team', 'person')),
  detail            text
    CONSTRAINT admissions_detail_check CHECK (detail IN ('settings_revision_missing')),
  retry_after_ms    bigint
    CONSTRAINT admissions_retry_after_ms_check CHECK (retry_after_ms >= 0),
  CONSTRAINT admissions_pkey PRIMARY KEY (request_id),
  CONSTRAINT admissions_refusal_check
    CHECK ((verdict = 'admitted') = (cause IS NULL) AND (cause IS NULL) = (scope IS NULL)),
  CONSTRAINT admissions_detail_pair_check
    CHECK ((verdict = 'refused_unknown_revision') = (detail IS NOT NULL))
);

CREATE INDEX admissions_organization_principal_ix
  ON hv_inference.admissions (organization_id, principal_id);

ALTER TABLE hv_inference.requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.requests FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.requests FOR ALL
  USING (organization_id IS NOT DISTINCT FROM nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id IS NOT DISTINCT FROM nullif(current_setting('app.current_org', true), '')::uuid);

ALTER TABLE hv_inference.introspection_verdicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.introspection_verdicts FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.introspection_verdicts FOR ALL
  USING (organization_id IS NOT DISTINCT FROM nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id IS NOT DISTINCT FROM nullif(current_setting('app.current_org', true), '')::uuid);

ALTER TABLE hv_inference.admissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.admissions FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON hv_inference.admissions FOR ALL
  USING (organization_id = nullif(current_setting('app.current_org', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('app.current_org', true), '')::uuid);
