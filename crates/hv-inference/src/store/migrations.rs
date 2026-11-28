//! The paired migrations and the journal rules both adapters share.
//!
//! A pair is two files with the same number and slug, one per dialect, under
//! `crates/hv-inference/migrations/{sqlite,postgres}/`. Both are embedded
//! here; the adapters run them and journal each in the same transaction as
//! `(version, applied_ms, sha256)`, where `sha256` is the digest of the file
//! the adapter ran. [`pending`] is the one planner: it refuses a journal that
//! is not a prefix of the embedded pairs, an applied file whose digest
//! drifted, a store ahead of this build, and any move backwards.

use sha2::{Digest as _, Sha256};

use super::MigrationRefusal;

/// The two dialects of the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Dialect {
    /// The owner SQLite file (Just me).
    Sqlite,
    /// The PostgreSQL adapter (team and hosted servers).
    Postgres,
}

impl Dialect {
    /// Both dialects, SQLite first.
    pub const ALL: [Dialect; 2] = [Dialect::Sqlite, Dialect::Postgres];

    /// The migration directory under `crates/hv-inference/migrations/`.
    pub const fn dir(self) -> &'static str {
        match self {
            Dialect::Sqlite => "sqlite",
            Dialect::Postgres => "postgres",
        }
    }

    /// The physical name of a logical table: `hv_inference_<name>` in SQLite,
    /// which has no schemas, and `hv_inference.<name>` in PostgreSQL.
    pub fn table(self, logical: &str) -> String {
        match self {
            Dialect::Sqlite => format!("hv_inference_{logical}"),
            Dialect::Postgres => format!("hv_inference.{logical}"),
        }
    }

    /// The journal's physical name.
    pub const fn journal(self) -> &'static str {
        match self {
            Dialect::Sqlite => "hv_inference_schema_migrations",
            Dialect::Postgres => "hv_inference.schema_migrations",
        }
    }
}

/// One migration pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Migration {
    /// The pair's number; the store's writer schema after it.
    pub version: u64,
    /// The pair's slug, the same in both file names.
    pub slug: &'static str,
    /// The SQLite file's text.
    pub sqlite: &'static str,
    /// The PostgreSQL file's text.
    pub postgres: &'static str,
}

impl Migration {
    /// The file this dialect runs.
    pub const fn sql(&self, dialect: Dialect) -> &'static str {
        match dialect {
            Dialect::Sqlite => self.sqlite,
            Dialect::Postgres => self.postgres,
        }
    }

    /// `NNNN_<slug>.sql`, the same in both directories.
    pub fn file_name(&self) -> String {
        format!("{:04}_{}.sql", self.version, self.slug)
    }

    /// The lower-case hex sha256 of this dialect's file: what the journal
    /// records and later checks.
    pub fn sha256(&self, dialect: Dialect) -> String {
        sha256_hex(self.sql(dialect).as_bytes())
    }
}

/// Every pair, in order.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        slug: "usage_facts_baseline",
        sqlite: include_str!("../../migrations/sqlite/0001_usage_facts_baseline.sql"),
        postgres: include_str!("../../migrations/postgres/0001_usage_facts_baseline.sql"),
    },
    Migration {
        version: 2,
        slug: "usage_fact_tokenomics_dimensions",
        sqlite: include_str!("../../migrations/sqlite/0002_usage_fact_tokenomics_dimensions.sql"),
        postgres: include_str!(
            "../../migrations/postgres/0002_usage_fact_tokenomics_dimensions.sql"
        ),
    },
    Migration {
        version: 3,
        slug: "request_class_daily",
        sqlite: include_str!("../../migrations/sqlite/0003_request_class_daily.sql"),
        postgres: include_str!("../../migrations/postgres/0003_request_class_daily.sql"),
    },
    Migration {
        version: 4,
        slug: "fact_seq",
        sqlite: include_str!("../../migrations/sqlite/0004_fact_seq.sql"),
        postgres: include_str!("../../migrations/postgres/0004_fact_seq.sql"),
    },
    Migration {
        version: 5,
        slug: "remote_requests",
        sqlite: include_str!("../../migrations/sqlite/0005_remote_requests.sql"),
        postgres: include_str!("../../migrations/postgres/0005_remote_requests.sql"),
    },
    // Team wave PR 6 (the team daily budget, BEY-7684): 0006, the number the
    // coordinator assigned across the team chain (PR 5 takes 0005).
    Migration {
        version: 6,
        slug: "team_budget",
        sqlite: include_str!("../../migrations/sqlite/0006_team_budget.sql"),
        postgres: include_str!("../../migrations/postgres/0006_team_budget.sql"),
    },
    Migration {
        version: 7,
        slug: "signer_audit_and_client_journal",
        sqlite: include_str!("../../migrations/sqlite/0007_signer_audit_and_client_journal.sql"),
        postgres: include_str!(
            "../../migrations/postgres/0007_signer_audit_and_client_journal.sql"
        ),
    },
    Migration {
        version: 8,
        slug: "usage_facts_catalog_validation",
        sqlite: include_str!("../../migrations/sqlite/0008_usage_facts_catalog_validation.sql"),
        postgres: include_str!("../../migrations/postgres/0008_usage_facts_catalog_validation.sql"),
    },
    Migration {
        version: 9,
        slug: "team_usage",
        sqlite: include_str!("../../migrations/sqlite/0009_team_usage.sql"),
        postgres: include_str!("../../migrations/postgres/0009_team_usage.sql"),
    },
    Migration {
        version: 10,
        slug: "economics_read_views",
        sqlite: include_str!("../../migrations/sqlite/0010_economics_read_views.sql"),
        postgres: include_str!("../../migrations/postgres/0010_economics_read_views.sql"),
    },
    Migration {
        version: 11,
        slug: "native_request_claim",
        sqlite: include_str!("../../migrations/sqlite/0011_native_request_claim.sql"),
        postgres: include_str!("../../migrations/postgres/0011_native_request_claim.sql"),
    },
    Migration {
        version: 12,
        slug: "spent_jti",
        sqlite: include_str!("../../migrations/sqlite/0012_spent_jti.sql"),
        postgres: include_str!("../../migrations/postgres/0012_spent_jti.sql"),
    },
    Migration {
        version: 13,
        slug: "local_fact_scope",
        sqlite: include_str!("../../migrations/sqlite/0013_local_fact_scope.sql"),
        postgres: include_str!("../../migrations/postgres/0013_local_fact_scope.sql"),
    },
    Migration {
        version: 14,
        slug: "facts_operation_index",
        sqlite: include_str!("../../migrations/sqlite/0014_facts_operation_index.sql"),
        postgres: include_str!("../../migrations/postgres/0014_facts_operation_index.sql"),
    },
    Migration {
        version: 15,
        slug: "owner_epochs",
        sqlite: include_str!("../../migrations/sqlite/0015_owner_epochs.sql"),
        postgres: include_str!("../../migrations/postgres/0015_owner_epochs.sql"),
    },
    Migration {
        version: 16,
        slug: "facts_commission_index",
        sqlite: include_str!("../../migrations/sqlite/0016_facts_commission_index.sql"),
        postgres: include_str!("../../migrations/postgres/0016_facts_commission_index.sql"),
    },
    Migration {
        version: 17,
        slug: "requests_campaign_trial",
        sqlite: include_str!("../../migrations/sqlite/0017_requests_campaign_trial.sql"),
        postgres: include_str!("../../migrations/postgres/0017_requests_campaign_trial.sql"),
    },
    Migration {
        version: 18,
        slug: "requests_dispatch_billing",
        sqlite: include_str!("../../migrations/sqlite/0018_requests_dispatch_billing.sql"),
        postgres: include_str!("../../migrations/postgres/0018_requests_dispatch_billing.sql"),
    },
];

/// The writer schema this build moves a store to: the highest pair.
pub const WRITER_SCHEMA: u64 = MIGRATIONS[MIGRATIONS.len() - 1].version;

const _: () = assert!(
    WRITER_SCHEMA == 18,
    "0001..0018 set the writer schema to 18"
);

/// One journal row as an adapter read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalRow {
    pub version: u64,
    pub applied_ms: i64,
    pub sha256: String,
}

/// The writer schema a journal records: its highest version, 0 when empty
/// (an absent store, `hypervibe.migration/1`).
pub fn writer_schema(journal: &[JournalRow]) -> u64 {
    journal.iter().map(|row| row.version).max().unwrap_or(0)
}

/// The pairs to apply, in order, to move a store with `journal` to `target`.
///
/// Refused, with nothing to apply, when the journal is not a prefix of the
/// embedded pairs, when an applied row's digest is not this build's file for
/// that version, when the store is ahead of this build, when `target` is not a
/// version this build carries, or when `target` is below the writer schema.
pub fn pending(
    dialect: Dialect,
    journal: &[JournalRow],
    target: u64,
) -> Result<Vec<&'static Migration>, MigrationRefusal> {
    let found: Vec<u64> = journal.iter().map(|row| row.version).collect();
    let current = writer_schema(journal);
    if current > WRITER_SCHEMA {
        return Err(MigrationRefusal::Ahead {
            writer_schema: current,
            known: WRITER_SCHEMA,
        });
    }
    if journal.len() > MIGRATIONS.len()
        || journal
            .iter()
            .zip(MIGRATIONS)
            .any(|(row, migration)| row.version != migration.version)
    {
        return Err(MigrationRefusal::Gap { found });
    }
    for (row, migration) in journal.iter().zip(MIGRATIONS) {
        let embedded = migration.sha256(dialect);
        if row.sha256 != embedded {
            return Err(MigrationRefusal::Drift {
                version: row.version,
                recorded: row.sha256.clone(),
                embedded,
            });
        }
    }
    if target != 0
        && !MIGRATIONS
            .iter()
            .any(|migration| migration.version == target)
    {
        return Err(MigrationRefusal::UnknownTarget { target });
    }
    if target < current {
        return Err(MigrationRefusal::Behind {
            writer_schema: current,
            target,
        });
    }
    Ok(MIGRATIONS
        .iter()
        .filter(|migration| migration.version > current && migration.version <= target)
        .collect())
}

/// Lower-case hex sha256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn row(version: u64, dialect: Dialect) -> JournalRow {
        JournalRow {
            version,
            applied_ms: 0,
            sha256: MIGRATIONS
                .iter()
                .find(|m| m.version == version)
                .expect("registered pair")
                .sha256(dialect),
        }
    }

    /// The pairs on disk are exactly the embedded pairs: the same file names
    /// in both directories, numbered increasingly from 0001, each file's
    /// bytes the embedded text. A file added to one directory only, or added
    /// to both but not embedded, fails here.
    #[test]
    fn the_pairs_on_disk_are_well_formed_and_embedded() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut names = Vec::new();
        for dialect in Dialect::ALL {
            let mut files: Vec<String> = std::fs::read_dir(root.join(dialect.dir()))
                .expect("the migration directory exists")
                .map(|entry| entry.expect("a directory entry").file_name())
                .map(|name| name.into_string().expect("a UTF-8 file name"))
                .collect();
            files.sort();
            names.push(files);
        }
        assert_eq!(
            names[0], names[1],
            "the two dialects' migration files differ"
        );
        let expected: Vec<String> = MIGRATIONS.iter().map(Migration::file_name).collect();
        assert_eq!(names[0], expected, "a migration file is not embedded");
        assert_eq!(MIGRATIONS[0].version, 1);
        assert!(MIGRATIONS
            .windows(2)
            .all(|pair| pair[0].version + 1 == pair[1].version));
        for migration in MIGRATIONS {
            for dialect in Dialect::ALL {
                let path = root.join(dialect.dir()).join(migration.file_name());
                let on_disk = std::fs::read_to_string(&path).expect("read a migration file");
                assert_eq!(
                    on_disk,
                    migration.sql(dialect),
                    "{} drifted",
                    path.display()
                );
            }
        }
        let slugs: BTreeSet<&str> = MIGRATIONS.iter().map(|m| m.slug).collect();
        assert_eq!(slugs.len(), MIGRATIONS.len(), "a slug repeats");
    }

    #[test]
    fn an_absent_store_plans_every_pair_and_a_current_one_nothing() {
        for dialect in Dialect::ALL {
            let all = pending(dialect, &[], WRITER_SCHEMA).expect("plan");
            assert_eq!(
                all.iter().map(|m| m.version).collect::<Vec<_>>(),
                (1..=18).collect::<Vec<_>>()
            );
            let journal: Vec<JournalRow> = (1..=WRITER_SCHEMA).map(|v| row(v, dialect)).collect();
            assert!(pending(dialect, &journal, WRITER_SCHEMA)
                .expect("plan")
                .is_empty());
            assert_eq!(writer_schema(&journal), WRITER_SCHEMA);
            let partial = pending(dialect, &journal[..1], 2).expect("plan");
            assert_eq!(
                partial.iter().map(|m| m.version).collect::<Vec<_>>(),
                vec![2]
            );
        }
        assert_eq!(writer_schema(&[]), 0);
    }

    #[test]
    fn the_planner_refuses_gaps_drift_ahead_unknown_and_backwards() {
        let dialect = Dialect::Sqlite;
        let gap = vec![row(1, dialect), row(3, dialect)];
        assert!(matches!(
            pending(dialect, &gap, 3),
            Err(MigrationRefusal::Gap { .. })
        ));
        let mut drift = vec![row(1, dialect)];
        drift[0].sha256 = "0".repeat(64);
        assert!(matches!(
            pending(dialect, &drift, 3),
            Err(MigrationRefusal::Drift { version: 1, .. })
        ));
        // The other dialect's digest is drift too: a journal names its own file.
        let crossed = vec![row(1, Dialect::Postgres)];
        assert!(matches!(
            pending(dialect, &crossed, 3),
            Err(MigrationRefusal::Drift { version: 1, .. })
        ));
        let mut ahead: Vec<JournalRow> =
            MIGRATIONS.iter().map(|m| row(m.version, dialect)).collect();
        ahead.push(JournalRow {
            version: WRITER_SCHEMA + 1,
            applied_ms: 0,
            sha256: "a".repeat(64),
        });
        assert_eq!(
            pending(dialect, &ahead, WRITER_SCHEMA),
            Err(MigrationRefusal::Ahead {
                writer_schema: WRITER_SCHEMA + 1,
                known: WRITER_SCHEMA
            })
        );
        assert_eq!(
            pending(dialect, &[], WRITER_SCHEMA + 1),
            Err(MigrationRefusal::UnknownTarget {
                target: WRITER_SCHEMA + 1
            })
        );
        let current: Vec<JournalRow> = (1..=2).map(|v| row(v, dialect)).collect();
        assert_eq!(
            pending(dialect, &current, 1),
            Err(MigrationRefusal::Behind {
                writer_schema: 2,
                target: 1
            })
        );
    }

    #[test]
    fn every_registered_prefix_plans_its_remaining_pairs_and_no_unregistered_target() {
        for dialect in Dialect::ALL {
            let journal: Vec<_> = MIGRATIONS.iter().map(|m| row(m.version, dialect)).collect();
            for count in 0..=journal.len() {
                let plan = pending(dialect, &journal[..count], WRITER_SCHEMA)
                    .expect("a registered prefix");
                assert_eq!(plan, MIGRATIONS[count..].iter().collect::<Vec<_>>());
            }
            for version in 1..WRITER_SCHEMA {
                if !MIGRATIONS.iter().any(|m| m.version == version) {
                    assert_eq!(
                        pending(dialect, &[], version),
                        Err(MigrationRefusal::UnknownTarget { target: version })
                    );
                    let mut unknown = journal[..1].to_vec();
                    unknown.push(JournalRow {
                        version,
                        applied_ms: 0,
                        sha256: "a".repeat(64),
                    });
                    assert!(matches!(
                        pending(dialect, &unknown, WRITER_SCHEMA),
                        Err(MigrationRefusal::Gap { .. })
                    ));
                }
            }
            for omitted in 0..journal.len() {
                let mut gap = journal.clone();
                gap.remove(omitted);
                if omitted + 1 < journal.len() {
                    assert!(matches!(
                        pending(dialect, &gap, WRITER_SCHEMA),
                        Err(MigrationRefusal::Gap { .. })
                    ));
                }
            }
        }
    }

    #[test]
    fn digests_are_lower_case_hex_of_the_file() {
        // sha256("") is the well-known empty digest.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        for migration in MIGRATIONS {
            for dialect in Dialect::ALL {
                let digest = migration.sha256(dialect);
                assert_eq!(digest.len(), 64);
                assert!(digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            }
            assert_ne!(
                migration.sha256(Dialect::Sqlite),
                migration.sha256(Dialect::Postgres),
                "the two dialect files of a pair are distinct files"
            );
        }
    }
}
