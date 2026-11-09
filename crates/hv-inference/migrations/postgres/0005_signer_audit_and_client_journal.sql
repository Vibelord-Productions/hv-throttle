-- hv-inference store, PostgreSQL edition, migration 0005_signer_audit_and_client_journal.
-- Paired with sqlite/0005_signer_audit_and_client_journal.sql.
--
-- THE MEMBER MACHINE'S TWO ROWS (Throttle's team wave spec, section 3,
-- "Stores": PR 7, owner @hypervibe.throttle-runtime, Linear BEY-7685).
-- hv-inferenced in the `remote-client` composition on a team workstation
-- signs DPoP proofs for the person's session and forwards `hv.inference/1`
-- frames to the team server. It keeps two machine-local rows, and only in the
-- SQLite edition: no money and no usage, so a `remote-client` machine still
-- carries no hv-inference money store.
--
--   DM-HVI-SIGN, `hv_inference.sign_audit`: one row per `session`, `sign` and
--     `store-session` answer of the signer socket and per refused forwarded
--     frame (`infer`, `catalog`, `usage`). It names the installed ReleaseSet
--     artifact the binary admission admitted, by id and digest (decision
--     A48). A binary named by its path alone proves nothing, because A48
--     admits a digest, not a path, so `executable_path` is only ever written
--     beside `artifact_digest` (`sign_audit_path_beside_digest_check`). No
--     bearer, no proof and no seed has a column.
--   DM-HVI-CLIENT-JOURNAL, `hv_inference.request_journal`: one row per
--     forwarded `infer` frame, keyed by the request's operation id and its
--     start, with Throttle's request id once the team server echoes it, the
--     outcome (`completed`, `cut` or `refused:<row>`) and the settings
--     revision the answer named. PR 8's R5 join reads it to show an unknown
--     cost line as `pending_fact` rather than nothing.
--
-- Both rows are kept for `inference.client.journal_retention` (Throttle's
-- descriptor document) and pruned by their own time column.
--
-- NUMBERING. The next free number in the one forward-only `hv_inference`
-- chain at this pair's open (team wave spec section 5): if another pull
-- request merges a 0005 first, this pair renumbers before it merges.
--
-- THIS EDITION carries the same logical tables so the one parity test holds
-- (one logical schema, one journal). No team or hosted server writes them:
-- row-level security is enabled and forced with no policy, so every role
-- that is not a superuser reads and writes nothing here.

CREATE TABLE hv_inference.sign_audit (
  at                timestamptz NOT NULL,
  op                text        NOT NULL
    CONSTRAINT sign_audit_op_check
    CHECK (op IN ('session', 'sign', 'store-session', 'infer', 'catalog', 'usage')),
  purpose           text        NOT NULL
    CONSTRAINT sign_audit_purpose_check
    CHECK (purpose IN ('inference', 'attach-remote', 'usage', 'platform-admin', 'session')),
  server            text        NOT NULL
    CONSTRAINT sign_audit_server_check
    CHECK (length(server) BETWEEN 9 AND 2048 AND substr(server, 1, 8) = 'https://'),
  htm               text,
  route             text,
  peer_uid          bigint      NOT NULL
    CONSTRAINT sign_audit_peer_uid_check CHECK (peer_uid >= 0),
  identified_by     text
    CONSTRAINT sign_audit_identified_by_check CHECK (identified_by IN ('pidfd', 'start_time')),
  artifact_id       text,
  artifact_digest   text
    CONSTRAINT sign_audit_artifact_digest_check
    CHECK (length(artifact_digest) = 71 AND substr(artifact_digest, 1, 7) = 'sha256:'),
  executable_path   text,
  release_id        text,
  outcome           text        NOT NULL
    CONSTRAINT sign_audit_outcome_check
    CHECK (outcome = 'admitted' OR (length(outcome) > 8 AND substr(outcome, 1, 8) = 'refused:')),
  lease_expires_at  timestamptz,
  CONSTRAINT sign_audit_path_beside_digest_check
    CHECK (executable_path IS NULL OR artifact_digest IS NOT NULL),
  CONSTRAINT sign_audit_route_check
    CHECK ((htm IS NULL OR op = 'sign') AND (route IS NULL OR htm IS NOT NULL)),
  CONSTRAINT sign_audit_admitted_check
    CHECK (outcome <> 'admitted'
           OR (artifact_id IS NOT NULL AND artifact_digest IS NOT NULL AND identified_by IS NOT NULL)),
  CONSTRAINT sign_audit_lease_check
    CHECK (lease_expires_at IS NULL OR (op = 'session' AND outcome = 'admitted'))
);

CREATE INDEX sign_audit_at_ix ON hv_inference.sign_audit (at);

CREATE TABLE hv_inference.request_journal (
  operation_id            text        NOT NULL
    CONSTRAINT request_journal_operation_id_check CHECK (length(operation_id) BETWEEN 1 AND 256),
  request_id              text
    CONSTRAINT request_journal_request_id_check CHECK (length(request_id) BETWEEN 1 AND 256),
  server                  text        NOT NULL
    CONSTRAINT request_journal_server_check
    CHECK (length(server) BETWEEN 9 AND 2048 AND substr(server, 1, 8) = 'https://'),
  started_at              timestamptz NOT NULL,
  ended_at                timestamptz,
  outcome                 text
    CONSTRAINT request_journal_outcome_check
    CHECK (outcome IN ('completed', 'cut')
           OR (length(outcome) > 8 AND substr(outcome, 1, 8) = 'refused:')),
  settings_revision_seen  bigint
    CONSTRAINT request_journal_settings_revision_check CHECK (settings_revision_seen >= 0),
  CONSTRAINT request_journal_pkey PRIMARY KEY (operation_id, started_at),
  CONSTRAINT request_journal_ended_check CHECK ((ended_at IS NULL) = (outcome IS NULL))
);

CREATE INDEX request_journal_started_ix ON hv_inference.request_journal (started_at);

ALTER TABLE hv_inference.sign_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.sign_audit FORCE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.request_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE hv_inference.request_journal FORCE ROW LEVEL SECURITY;
