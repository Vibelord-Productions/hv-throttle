-- hv-inference store, SQLite edition, migration 0017_requests_campaign_trial.
-- Paired with postgres/0017_requests_campaign_trial.sql, which carries the
-- provenance (VIBE-3730, the benchmark campaign's trial session) and the
-- meaning of each CHECK. The two files take the same logical changes; this
-- file records how SQLite takes them.
--
-- SQLite cannot drop or change a CHECK (there is no ALTER TABLE ... DROP
-- CONSTRAINT), so the table is rebuilt inside the adapter's one IMMEDIATE
-- migration transaction, as 0008 and 0013 rebuilt theirs: rename the table
-- aside, create it again, copy every row, drop the old table, and create its
-- four indexes again under their own names (the primary key comes back with
-- the table). Every other column and CHECK is the table as 0005 and 0011 left
-- it, in the same column order; 0011's four appended columns are laid out one
-- column a line, with the same constraint.
--
--   * `requests_principal_kind_check`, `requests_session_method_check` and
--     `requests_actor_kind_check` are not declared again. In their places:
--     `requests_principal_kinds_check` (person, machine),
--     `requests_session_methods_check` (the three person methods and
--     `campaign_trial`) and `requests_actor_kinds_check` (person, machine).
--   * `requests_trial_machine_check` is the one row CHECK that ties them:
--     the method is `campaign_trial` exactly when the actor kind is `machine`,
--     and exactly when the principal kind is `machine`. `IS` is SQLite's
--     null-safe equality (PostgreSQL's `IS NOT DISTINCT FROM`), so a NULL
--     kind beside `campaign_trial` is refused, and a row with no stamp at all
--     (refused before any identity, or the local socket's row) stands.
--
-- Every row that exists before this migration has a person's method or none,
-- and a person's kinds or none, so every row satisfies the new CHECKs and the
-- copy refuses nothing. No trigger or view names the table and no foreign key
-- refers to it, so nothing else is rebuilt.

ALTER TABLE hv_inference_requests RENAME TO hv_inference_requests_pre_0017;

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
    CONSTRAINT requests_principal_kinds_check CHECK (principal_kind IN ('person', 'machine')),
  principal_id       TEXT,
  organization_id    TEXT    CHECK (length(organization_id) = 36 AND organization_id NOT GLOB '*[^0-9a-f-]*'),
  machine_id         TEXT,
  session_method     TEXT
    CONSTRAINT requests_session_methods_check
    CHECK (session_method IN ('browser_pkce', 'web_pkce', 'device_code', 'campaign_trial')),
  key_thumbprint     TEXT
    CONSTRAINT requests_key_thumbprint_check CHECK (length(key_thumbprint) = 43),
  actor_kind         TEXT
    CONSTRAINT requests_actor_kinds_check CHECK (actor_kind IN ('person', 'machine')),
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
  payload_digest     TEXT,
  request_class      TEXT,
  catalog_revision   TEXT,
  outcome            TEXT
    CONSTRAINT requests_outcome_check CHECK (outcome IN ('admitted', 'terminal')),
  CONSTRAINT requests_pkey PRIMARY KEY (request_id),
  CONSTRAINT requests_refusal_check CHECK ((route = 'served') = (refusal IS NULL)),
  CONSTRAINT requests_actor_check CHECK ((actor_kind IS NULL) = (actor_id IS NULL)),
  CONSTRAINT requests_capacity_pair_check
    CHECK ((capacity_cause IS NULL) = (capacity_scope IS NULL)),
  CONSTRAINT requests_remote_stamp_check
    CHECK (route <> 'served' OR ingress <> 'remote'
           OR (principal_id IS NOT NULL AND organization_id IS NOT NULL
               AND key_thumbprint IS NOT NULL AND actor_id IS NOT NULL)),
  CONSTRAINT requests_trial_machine_check
    CHECK ((session_method IS 'campaign_trial') = (actor_kind IS 'machine')
           AND (session_method IS 'campaign_trial') = (principal_kind IS 'machine'))
) STRICT;

INSERT INTO hv_inference_requests (
  "request_id",
  "operation_id",
  "received_at",
  "ingress",
  "route",
  "refusal",
  "principal_kind",
  "principal_id",
  "organization_id",
  "machine_id",
  "session_method",
  "key_thumbprint",
  "actor_kind",
  "actor_id",
  "role",
  "lane",
  "attribution",
  "settings_revision",
  "capacity_cause",
  "capacity_scope",
  "payload_digest",
  "request_class",
  "catalog_revision",
  "outcome"
)
SELECT
  "request_id",
  "operation_id",
  "received_at",
  "ingress",
  "route",
  "refusal",
  "principal_kind",
  "principal_id",
  "organization_id",
  "machine_id",
  "session_method",
  "key_thumbprint",
  "actor_kind",
  "actor_id",
  "role",
  "lane",
  "attribution",
  "settings_revision",
  "capacity_cause",
  "capacity_scope",
  "payload_digest",
  "request_class",
  "catalog_revision",
  "outcome"
FROM hv_inference_requests_pre_0017;

DROP TABLE hv_inference_requests_pre_0017;

CREATE INDEX requests_operation_ix ON hv_inference_requests (operation_id);
CREATE INDEX requests_organization_received_ix
  ON hv_inference_requests (organization_id, received_at);
CREATE UNIQUE INDEX requests_live_operation_key
  ON hv_inference_requests (organization_id, operation_id)
  WHERE route = 'served' AND outcome IS NULL AND payload_digest IS NOT NULL;
CREATE UNIQUE INDEX requests_live_local_operation_key
  ON hv_inference_requests (operation_id)
  WHERE organization_id IS NULL AND route = 'served'
    AND outcome IS NULL AND payload_digest IS NOT NULL;
