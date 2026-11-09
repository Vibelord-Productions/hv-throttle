-- hv-inference store, SQLite edition, migration 0005_signer_audit_and_client_journal.
-- Paired with postgres/0005_signer_audit_and_client_journal.sql, which carries
-- the provenance and the rules (Throttle's team wave PR 7, BEY-7685).
--
-- This edition is the one a `remote-client` machine writes: DM-HVI-SIGN and
-- DM-HVI-CLIENT-JOURNAL, kept for `inference.client.journal_retention`.
--
-- Dialect differences only: instants are INTEGER microseconds since the Unix
-- epoch (UTC), as every timestamp of this store.

CREATE TABLE hv_inference_sign_audit (
  at                INTEGER NOT NULL,
  op                TEXT    NOT NULL
    CONSTRAINT sign_audit_op_check
    CHECK (op IN ('session', 'sign', 'store-session', 'infer', 'catalog', 'usage')),
  purpose           TEXT    NOT NULL
    CONSTRAINT sign_audit_purpose_check
    CHECK (purpose IN ('inference', 'attach-remote', 'usage', 'platform-admin', 'session')),
  server            TEXT    NOT NULL
    CONSTRAINT sign_audit_server_check
    CHECK (length(server) BETWEEN 9 AND 2048 AND substr(server, 1, 8) = 'https://'),
  htm               TEXT,
  route             TEXT,
  peer_uid          INTEGER NOT NULL
    CONSTRAINT sign_audit_peer_uid_check CHECK (peer_uid >= 0),
  identified_by     TEXT
    CONSTRAINT sign_audit_identified_by_check CHECK (identified_by IN ('pidfd', 'start_time')),
  artifact_id       TEXT,
  artifact_digest   TEXT
    CONSTRAINT sign_audit_artifact_digest_check
    CHECK (length(artifact_digest) = 71 AND substr(artifact_digest, 1, 7) = 'sha256:'),
  executable_path   TEXT,
  release_id        TEXT,
  outcome           TEXT    NOT NULL
    CONSTRAINT sign_audit_outcome_check
    CHECK (outcome = 'admitted' OR (length(outcome) > 8 AND substr(outcome, 1, 8) = 'refused:')),
  lease_expires_at  INTEGER,
  CONSTRAINT sign_audit_path_beside_digest_check
    CHECK (executable_path IS NULL OR artifact_digest IS NOT NULL),
  CONSTRAINT sign_audit_route_check
    CHECK ((htm IS NULL OR op = 'sign') AND (route IS NULL OR htm IS NOT NULL)),
  CONSTRAINT sign_audit_admitted_check
    CHECK (outcome <> 'admitted'
           OR (artifact_id IS NOT NULL AND artifact_digest IS NOT NULL AND identified_by IS NOT NULL)),
  CONSTRAINT sign_audit_lease_check
    CHECK (lease_expires_at IS NULL OR (op = 'session' AND outcome = 'admitted'))
) STRICT;

CREATE INDEX sign_audit_at_ix ON hv_inference_sign_audit (at);

CREATE TABLE hv_inference_request_journal (
  operation_id            TEXT    NOT NULL
    CONSTRAINT request_journal_operation_id_check CHECK (length(operation_id) BETWEEN 1 AND 256),
  request_id              TEXT
    CONSTRAINT request_journal_request_id_check CHECK (length(request_id) BETWEEN 1 AND 256),
  server                  TEXT    NOT NULL
    CONSTRAINT request_journal_server_check
    CHECK (length(server) BETWEEN 9 AND 2048 AND substr(server, 1, 8) = 'https://'),
  started_at              INTEGER NOT NULL,
  ended_at                INTEGER,
  outcome                 TEXT
    CONSTRAINT request_journal_outcome_check
    CHECK (outcome IN ('completed', 'cut')
           OR (length(outcome) > 8 AND substr(outcome, 1, 8) = 'refused:')),
  settings_revision_seen  INTEGER
    CONSTRAINT request_journal_settings_revision_check CHECK (settings_revision_seen >= 0),
  CONSTRAINT request_journal_pkey PRIMARY KEY (operation_id, started_at),
  CONSTRAINT request_journal_ended_check CHECK ((ended_at IS NULL) = (outcome IS NULL))
) STRICT;

CREATE INDEX request_journal_started_ix ON hv_inference_request_journal (started_at);
