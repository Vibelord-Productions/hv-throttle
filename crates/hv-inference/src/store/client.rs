//! The machine-local rows of a `remote-client` machine (store migration
//! 0007; Throttle's team wave spec, section 3, "Stores", PR 7).
//!
//! hv-inferenced in the `remote-client` composition keeps two rows in its
//! own SQLite edition of this store, beside no money and no usage:
//!
//! - [`SignAuditRow`], DM-HVI-SIGN (`hv_inference.sign_audit`): one row per
//!   answer of the signer socket (`session`, `sign`, `store-session`) and per
//!   refused forwarded frame (`infer`, `catalog`, `usage`). It names the
//!   installed ReleaseSet artifact the binary admission admitted, by id and
//!   digest (decision A48); the executable's path is only ever written beside
//!   the digest, never in its place. No bearer, proof or seed has a column.
//! - [`RequestJournalRow`], DM-HVI-CLIENT-JOURNAL
//!   (`hv_inference.request_journal`): one row per forwarded `infer` frame,
//!   opened when the frame is forwarded and closed with its outcome, so the
//!   R5 join (PR 8) can show an unknown cost line as `pending_fact` rather
//!   than nothing.
//!
//! Both are pruned by their own time column after
//! `inference.client.journal_retention`. The writer is the SQLite adapter
//! (`SqliteStore::record_sign_audit`, `open_request`, `close_request`,
//! `prune_client_records`); the PostgreSQL edition carries the same tables
//! for the parity test and refuses every row (row-level security with no
//! policy).

/// One DM-HVI-SIGN row (`hv_inference.sign_audit`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignAuditRow {
    /// When the answer was given, microseconds since the Unix epoch (UTC).
    pub at_us: i64,
    /// `session`, `sign`, `store-session`, `infer`, `catalog` or `usage`.
    pub op: String,
    /// The `SigningPurpose` asked for (or the forwarded frame's).
    pub purpose: String,
    /// The team origin, `https://<host>`.
    pub server: String,
    /// For a `sign`: the method asked for.
    pub htm: Option<String>,
    /// For a `sign`: the matched row's method and template, never the
    /// `htu` with its query.
    pub route: Option<String>,
    /// The peer's uid, from its socket credentials.
    pub peer_uid: i64,
    /// `pidfd` or `start_time`; `None` when the executable was not identified.
    pub identified_by: Option<String>,
    /// The admitted artifact's id.
    pub artifact_id: Option<String>,
    /// The admitted artifact's digest, or on a refusal the sha256 computed
    /// (`sha256:` and 64 hex digits); `None` when nothing was identified.
    pub artifact_digest: Option<String>,
    /// The executable's path, only ever beside the digest.
    pub executable_path: Option<String>,
    /// The installed ReleaseSet's id.
    pub release_id: Option<String>,
    /// `admitted` or `refused:<word>`.
    pub outcome: String,
    /// For an admitted `session` lookup: when the lease ends, microseconds.
    pub lease_expires_at_us: Option<i64>,
}

/// One DM-HVI-CLIENT-JOURNAL row (`hv_inference.request_journal`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestJournalRow {
    /// The forwarded request's `operation_id`.
    pub operation_id: String,
    /// Throttle's request id, once the team server echoed it.
    pub request_id: Option<String>,
    /// The team origin the frame went to.
    pub server: String,
    /// When the frame was forwarded, microseconds.
    pub started_at_us: i64,
    /// When the answer ended, microseconds; `None` while it is open.
    pub ended_at_us: Option<i64>,
    /// `completed`, `cut` or `refused:<row>`; `None` while it is open.
    pub outcome: Option<String>,
    /// The settings revision the answer named, when it named one.
    pub settings_revision_seen: Option<i64>,
}

/// How a journal row is closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestClose {
    /// The row's operation id.
    pub operation_id: String,
    /// The row's start, microseconds: with the operation id, its key.
    pub started_at_us: i64,
    /// Throttle's request id, when the answer echoed one.
    pub request_id: Option<String>,
    /// When the answer ended, microseconds.
    pub ended_at_us: i64,
    /// `completed`, `cut` or `refused:<row>`.
    pub outcome: String,
    /// The settings revision the answer named, when it named one.
    pub settings_revision_seen: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::sqlite::SqliteStore;
    use crate::store::{Refusal, StoreError};

    const SERVER: &str = "https://team.example.test";
    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

    fn migrated() -> SqliteStore {
        let mut store = SqliteStore::open_in_memory().expect("open");
        store.migrate().expect("migrate");
        store
    }

    fn admitted_session(at_us: i64) -> SignAuditRow {
        SignAuditRow {
            at_us,
            op: "session".to_owned(),
            purpose: "attach-remote".to_owned(),
            server: SERVER.to_owned(),
            htm: None,
            route: None,
            peer_uid: 1000,
            identified_by: Some("pidfd".to_owned()),
            artifact_id: Some("hv-x86_64-unknown-linux-gnu".to_owned()),
            artifact_digest: Some(DIGEST.to_owned()),
            executable_path: Some("/home/u/.hyper/current/bin/hyper".to_owned()),
            release_id: Some("release:internal-1".to_owned()),
            outcome: "admitted".to_owned(),
            lease_expires_at_us: Some(at_us + 300_000_000),
        }
    }

    fn check(result: Result<(), StoreError>) -> String {
        match result {
            Err(StoreError::Refused(Refusal::Check(name))) => name,
            other => panic!("expected a CHECK refusal, got {other:?}"),
        }
    }

    #[test]
    fn the_sign_audit_keeps_each_answer_with_the_artifact_digest_and_purpose() {
        let mut store = migrated();
        let admitted = admitted_session(1_000);
        store
            .record_sign_audit(&admitted)
            .expect("an admitted lookup");
        let refused = SignAuditRow {
            at_us: 2_000,
            op: "sign".to_owned(),
            purpose: "inference".to_owned(),
            htm: Some("POST".to_owned()),
            route: None,
            identified_by: None,
            artifact_id: None,
            artifact_digest: None,
            executable_path: None,
            release_id: None,
            outcome: "refused:binary_not_admitted".to_owned(),
            lease_expires_at_us: None,
            ..admitted_session(2_000)
        };
        store.record_sign_audit(&refused).expect("a refusal");
        assert_eq!(
            store.sign_audit(10).expect("read"),
            vec![admitted, refused.clone()]
        );
        // The bounded read keeps the newest rows.
        assert_eq!(store.sign_audit(1).expect("read"), vec![refused]);
    }

    #[test]
    fn the_sign_audit_refuses_a_path_alone_and_every_out_of_vocabulary_value() {
        let mut store = migrated();
        let base = admitted_session(1_000);
        let cases = [
            (
                SignAuditRow {
                    artifact_id: None,
                    artifact_digest: None,
                    outcome: "refused:binary_not_admitted".to_owned(),
                    lease_expires_at_us: None,
                    ..base.clone()
                },
                "sign_audit_path_beside_digest_check",
            ),
            (
                SignAuditRow {
                    purpose: "helper".to_owned(),
                    ..base.clone()
                },
                "sign_audit_purpose_check",
            ),
            (
                SignAuditRow {
                    op: "machine_sign".to_owned(),
                    lease_expires_at_us: None,
                    ..base.clone()
                },
                "sign_audit_op_check",
            ),
            (
                SignAuditRow {
                    server: "http://team.example.test".to_owned(),
                    ..base.clone()
                },
                "sign_audit_server_check",
            ),
            (
                SignAuditRow {
                    outcome: "maybe".to_owned(),
                    lease_expires_at_us: None,
                    ..base.clone()
                },
                "sign_audit_outcome_check",
            ),
            (
                SignAuditRow {
                    artifact_digest: Some("sha256:short".to_owned()),
                    ..base.clone()
                },
                "sign_audit_artifact_digest_check",
            ),
            (
                SignAuditRow {
                    identified_by: Some("uid".to_owned()),
                    ..base.clone()
                },
                "sign_audit_identified_by_check",
            ),
            (
                SignAuditRow {
                    artifact_id: None,
                    ..base.clone()
                },
                "sign_audit_admitted_check",
            ),
            (
                SignAuditRow {
                    op: "sign".to_owned(),
                    htm: Some("POST".to_owned()),
                    ..base.clone()
                },
                "sign_audit_lease_check",
            ),
            (
                SignAuditRow {
                    route: Some("POST /api/v1/teams".to_owned()),
                    lease_expires_at_us: None,
                    ..base.clone()
                },
                "sign_audit_route_check",
            ),
            (
                SignAuditRow {
                    peer_uid: -1,
                    ..base.clone()
                },
                "sign_audit_peer_uid_check",
            ),
        ];
        for (row, want) in cases {
            assert_eq!(check(store.record_sign_audit(&row)), want);
        }
        assert!(store.sign_audit(100).expect("read").is_empty());
    }

    #[test]
    fn a_journal_row_opens_then_closes_once_with_the_echoed_request_id() {
        let mut store = migrated();
        store
            .open_request("op-1", SERVER, 5_000)
            .expect("open a row");
        assert_eq!(
            store.open_request("op-1", SERVER, 5_000),
            Err(StoreError::Refused(Refusal::Unique(vec![
                "operation_id".to_owned(),
                "started_at".to_owned()
            ])))
        );
        // A retry under the same operation id is a second row.
        store
            .open_request("op-1", SERVER, 6_000)
            .expect("a retry is a second row");
        let close = RequestClose {
            operation_id: "op-1".to_owned(),
            started_at_us: 5_000,
            request_id: Some("req_0193".to_owned()),
            ended_at_us: 5_500,
            outcome: "completed".to_owned(),
            settings_revision_seen: Some(7),
        };
        assert!(store.close_request(&close).expect("close"));
        assert!(
            !store.close_request(&close).expect("close again"),
            "a closed row is never closed twice"
        );
        let rows = store.request_journal(10).expect("read");
        assert_eq!(
            rows,
            vec![
                RequestJournalRow {
                    operation_id: "op-1".to_owned(),
                    request_id: Some("req_0193".to_owned()),
                    server: SERVER.to_owned(),
                    started_at_us: 5_000,
                    ended_at_us: Some(5_500),
                    outcome: Some("completed".to_owned()),
                    settings_revision_seen: Some(7),
                },
                RequestJournalRow {
                    operation_id: "op-1".to_owned(),
                    request_id: None,
                    server: SERVER.to_owned(),
                    started_at_us: 6_000,
                    ended_at_us: None,
                    outcome: None,
                    settings_revision_seen: None,
                },
            ]
        );
        let refused = RequestClose {
            started_at_us: 6_000,
            outcome: "unknown".to_owned(),
            ..close
        };
        assert_eq!(
            check(store.close_request(&refused).map(drop)),
            "request_journal_outcome_check"
        );
    }

    #[test]
    fn pruning_removes_both_rows_older_than_the_cut_and_keeps_the_rest() {
        let mut store = migrated();
        store
            .record_sign_audit(&admitted_session(1_000))
            .expect("old");
        store
            .record_sign_audit(&admitted_session(9_000))
            .expect("new");
        store.open_request("op-old", SERVER, 1_000).expect("old");
        store.open_request("op-new", SERVER, 9_000).expect("new");
        assert_eq!(store.prune_client_records(5_000).expect("prune"), 2);
        assert_eq!(
            store
                .sign_audit(10)
                .expect("read")
                .iter()
                .map(|row| row.at_us)
                .collect::<Vec<_>>(),
            vec![9_000]
        );
        assert_eq!(
            store
                .request_journal(10)
                .expect("read")
                .iter()
                .map(|row| row.operation_id.as_str())
                .collect::<Vec<_>>(),
            vec!["op-new"]
        );
    }
}
