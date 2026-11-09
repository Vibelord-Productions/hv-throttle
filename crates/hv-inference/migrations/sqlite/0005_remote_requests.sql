-- hv-inference store, SQLite edition, migration 0005_remote_requests. Paired
-- with postgres/0005_remote_requests.sql, which carries the provenance (team
-- wave PR 5, team-prs-5-8.md section 1, "Stores") and the meaning of each
-- column.
--
-- Dialect differences only:
--   * uuid columns are TEXT with an unnamed shape CHECK, as in 0001 to 0004;
--     timestamptz is INTEGER microseconds since the epoch.
--   * SQLite has no row-level security: one person owns the file, and every
--     read binds the organization.

CREATE TABLE hv_inference_requests (
  request_id         TEXT    NOT NULL CHECK (length(request_id) = 36 AND request_id NOT GLOB '*[^0-9a-f-]*'),
  operation_id       TEXT    CHECK (length(operation_id) = 36 AND operation_id NOT GLOB '*[^0-9a-f-]*'),
  received_at        INTEGER NOT NULL,
  ingress            TEXT    NOT NULL
    CONSTRAINT requests_ingress_check CHECK (ingress IN ('uds', 'remote')),
  route              TEXT    NOT NULL
    CONSTRAINT requests_route_check CHECK (route IN ('served', 'refused')),
  refusal            TEXT,
  principal_kind     TEXT
    CONSTRAINT requests_principal_kind_check CHECK (principal_kind IN ('person')),
  principal_id       TEXT,
  organization_id    TEXT    CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  machine_id         TEXT,
  session_method     TEXT
    CONSTRAINT requests_session_method_check
    CHECK (session_method IN ('browser_pkce', 'web_pkce', 'device_code')),
  key_thumbprint     TEXT
    CONSTRAINT requests_key_thumbprint_check CHECK (length(key_thumbprint) = 43),
  actor_kind         TEXT
    CONSTRAINT requests_actor_kind_check CHECK (actor_kind IN ('person')),
  actor_id           TEXT,
  role               TEXT
    CONSTRAINT requests_role_check CHECK (role IN ('member', 'admin', 'owner')),
  lane               TEXT,
  attribution        TEXT,
  settings_revision  INTEGER,
  capacity_cause     TEXT
    CONSTRAINT requests_capacity_cause_check
    CHECK (capacity_cause IN ('pool', 'concurrency', 'budget')),
  capacity_scope     TEXT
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
) STRICT;

CREATE INDEX requests_operation_ix ON hv_inference_requests (operation_id);
CREATE INDEX requests_organization_received_ix
  ON hv_inference_requests (organization_id, received_at);

CREATE TABLE hv_inference_introspection_verdicts (
  request_id       TEXT    NOT NULL CHECK (length(request_id) = 36 AND request_id NOT GLOB '*[^0-9a-f-]*'),
  organization_id  TEXT    CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  verdict          TEXT    NOT NULL
    CONSTRAINT introspection_verdicts_verdict_check
    CHECK (verdict IN ('live', 'not_live', 'scoped_session', 'peer_refused', 'busy',
                       'too_large', 'malformed', 'unavailable', 'unreachable')),
  answered_ms      INTEGER NOT NULL
    CONSTRAINT introspection_verdicts_answered_ms_check CHECK (answered_ms >= 0),
  CONSTRAINT introspection_verdicts_pkey PRIMARY KEY (request_id)
) STRICT;

CREATE TABLE hv_inference_admissions (
  request_id        TEXT    NOT NULL CHECK (length(request_id) = 36 AND request_id NOT GLOB '*[^0-9a-f-]*'),
  organization_id   TEXT    NOT NULL CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  principal_id      TEXT    NOT NULL,
  in_flight_before  INTEGER
    CONSTRAINT admissions_in_flight_before_check CHECK (in_flight_before >= 0),
  cap               INTEGER
    CONSTRAINT admissions_cap_check CHECK (cap >= 1),
  cap_source        TEXT
    CONSTRAINT admissions_cap_source_check CHECK (cap_source = 'default' OR cap_source LIKE 'team:%'),
  verdict           TEXT    NOT NULL
    CONSTRAINT admissions_verdict_check
    CHECK (verdict IN ('admitted', 'refused_cap', 'refused_budget', 'refused_unknown_revision')),
  cause             TEXT
    CONSTRAINT admissions_cause_check CHECK (cause IN ('pool', 'concurrency', 'budget')),
  scope             TEXT
    CONSTRAINT admissions_scope_check CHECK (scope IN ('team', 'person')),
  detail            TEXT
    CONSTRAINT admissions_detail_check CHECK (detail IN ('settings_revision_missing')),
  retry_after_ms    INTEGER
    CONSTRAINT admissions_retry_after_ms_check CHECK (retry_after_ms >= 0),
  CONSTRAINT admissions_pkey PRIMARY KEY (request_id),
  CONSTRAINT admissions_refusal_check
    CHECK ((verdict = 'admitted') = (cause IS NULL) AND (cause IS NULL) = (scope IS NULL)),
  CONSTRAINT admissions_detail_pair_check
    CHECK ((verdict = 'refused_unknown_revision') = (detail IS NOT NULL))
) STRICT;

CREATE INDEX admissions_organization_principal_ix
  ON hv_inference_admissions (organization_id, principal_id);
