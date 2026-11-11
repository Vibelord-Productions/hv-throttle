//! The store's registration under the owner migration contract
//! (`hypervibe.migration/1`, A38).
//!
//! hv-inference owns two stores, one per deployment kind, both rooted at the
//! `hv-inferenced` composition root (A34): `inference-sqlite`, the owner file
//! of `standalone-throttle`, `standalone-rocket` and `integrated-local`
//! (Just me), and
//! `inference-postgres`, the adapter of team and hosted servers. Each moves
//! by the same pairs, so both share the writer schema, the step ids
//! (`<store>@<to_schema>`) and the step kinds; each has its own migration
//! digest, over its own dialect's files.
//!
//! TODO(BEY-7531): the `hv-inferenced` root does not exist yet. When it lands
//! it answers `hv-inferenced migration <op> --json` from these facts and the
//! adapters' journals, and the release set gains these two `state_owners`
//! entries (A38; the release packaging spec adds an entry when a root's
//! migration contract ships). Nothing here invents that root.

use hv_contracts::ident::{BoundError, Id};
use hv_contracts::installation::migration::{step_id, Composition, StepKind};

use super::migrations::{sha256_hex, Dialect, MIGRATIONS, WRITER_SCHEMA};

/// The composition root that owns and migrates the store.
pub const ROOT: &str = "hv-inferenced";

/// One registered store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreRegistration {
    /// `StateOwner.store` and `MigrationRequest.store`.
    pub store: &'static str,
    pub dialect: Dialect,
    /// The compositions that run this store.
    pub compositions: &'static [Composition],
}

/// The owner SQLite file, on every composition that roots hv-inferenced:
/// `standalone-throttle`, `standalone-rocket` and `integrated-local` (Just
/// me). Each owns its inference store; hv-inferenced is never stateless,
/// because usage facts and holds are money (team wave spec section 0, rev 4;
/// the coordinator's ruling for `standalone-rocket`, 9 November 2026).
pub const INFERENCE_SQLITE: StoreRegistration = StoreRegistration {
    store: "inference-sqlite",
    dialect: Dialect::Sqlite,
    compositions: &[
        Composition::StandaloneThrottle,
        Composition::StandaloneRocket,
        Composition::IntegratedLocal,
    ],
};

/// Team and hosted servers: the PostgreSQL adapter.
pub const INFERENCE_POSTGRES: StoreRegistration = StoreRegistration {
    store: "inference-postgres",
    dialect: Dialect::Postgres,
    compositions: &[Composition::TeamServer, Composition::HostedServer],
};

/// Metadata-only member store, separate from both inference money adapters.
/// Release packaging registers this owner/store as `hv-inferenced:client-journal`.
pub const CLIENT_JOURNAL: StoreRegistration = StoreRegistration {
    store: "client-journal",
    dialect: Dialect::Sqlite,
    compositions: &[Composition::RemoteClient],
};

const CLIENT_SQL: &str = include_str!("../../migrations/client-journal/0001_metadata.sql");

/// The two money stores. The member-only `CLIENT_JOURNAL` has its own chain.
pub const STORES: [StoreRegistration; 2] = [INFERENCE_SQLITE, INFERENCE_POSTGRES];

impl StoreRegistration {
    /// The store id as the contract's bounded identifier.
    pub fn id(&self) -> Result<Id, BoundError> {
        Id::new(self.store)
    }

    /// The writer schema this build moves the store to.
    pub fn writer_schema(&self) -> u64 {
        if self.store == CLIENT_JOURNAL.store {
            return 1;
        }
        WRITER_SCHEMA
    }

    /// The step id of every pair, in order: `<store>@1` creates the store
    /// (schema 0, absent, to 1), and each later one moves to its registered version.
    pub fn step_ids(&self) -> Result<Vec<Id>, BoundError> {
        let store = self.id()?;
        if self.store == CLIENT_JOURNAL.store {
            return Ok(vec![step_id(&store, 1)?]);
        }
        MIGRATIONS
            .iter()
            .map(|migration| step_id(&store, migration.version))
            .collect()
    }

    /// What each step does to old readers. Every pair only adds: 0001 creates
    /// the store, 0002 adds nullable columns with no default, 0003 adds a
    /// table, 0004 adds the store-assigned `fact_seq` and its cursor table,
    /// 0005 adds the remote path's request record, introspection verdict and
    /// per-person admission tables (team wave PR 5).
    /// 0006 (team wave PR 6) adds nullable fact columns (the cost basis, the
    /// turn key, the commission, the settlement coverage and the R5 join
    /// keys), the policy application record and the team budget authority.
    /// 0007 adds the signer audit and client journal of a remote-client machine.
    /// 0008 removes the provider CHECK and adds a required catalogue revision
    /// with a sentinel for existing rows. It preserves old readers' columns.
    /// 0009 adds quota observations, usage-read audit rows and R5 indexes;
    /// 0010 adds the restricted economics role and views outside the pinned schema.
    /// 0011 adds nullable native claim identity columns.
    /// 0012 adds the durable spent proof table.
    /// None removes what an older reader needs. 0004's column is
    /// NOT NULL, so a build older than 0004 cannot write a store at 0004; it
    /// already refuses a store ahead of its writer schema, and marking the
    /// plan's boundary belongs to the composition root (BEY-7531).
    pub fn step_kind(&self, to_schema: u64) -> Option<StepKind> {
        (1..=self.writer_schema())
            .contains(&to_schema)
            .then_some(StepKind::Expand)
    }

    /// The digest of this store's migration path: sha256 over one line per
    /// pair, `<file name> <sha256 of this dialect's file>`.
    pub fn migration_digest(&self) -> String {
        if self.store == CLIENT_JOURNAL.store {
            return sha256_hex(
                format!("0001_metadata.sql {}\n", sha256_hex(CLIENT_SQL.as_bytes())).as_bytes(),
            );
        }
        let lines: String = MIGRATIONS
            .iter()
            .map(|m| format!("{} {}\n", m.file_name(), m.sha256(self.dialect)))
            .collect();
        sha256_hex(lines.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_client_registers_only_the_metadata_chain() {
        assert_eq!(CLIENT_JOURNAL.store, "client-journal");
        assert_eq!(CLIENT_JOURNAL.compositions, &[Composition::RemoteClient]);
        assert_eq!(CLIENT_JOURNAL.writer_schema(), 1);
        assert_eq!(
            CLIENT_JOURNAL.step_ids().unwrap()[0].as_str(),
            "client-journal@1"
        );
        assert_eq!(CLIENT_JOURNAL.step_kind(2), None);
        assert_eq!(CLIENT_JOURNAL.migration_digest().len(), 64);
        for owner in STORES {
            assert!(!owner.compositions.contains(&Composition::RemoteClient));
            assert_ne!(owner.migration_digest(), CLIENT_JOURNAL.migration_digest());
        }
    }

    #[test]
    fn the_two_stores_are_valid_contract_ids_with_derivable_step_ids() {
        for registration in STORES {
            let id = registration.id().expect("a bounded id");
            assert_eq!(id.as_str(), registration.store);
            let steps: Vec<String> = registration
                .step_ids()
                .expect("step ids")
                .into_iter()
                .map(Id::into_string)
                .collect();
            let expected: Vec<String> = MIGRATIONS
                .iter()
                .map(|m| format!("{}@{}", registration.store, m.version))
                .collect();
            assert_eq!(steps, expected);
            assert_eq!(registration.writer_schema(), 12);
            assert_eq!(registration.step_kind(1), Some(StepKind::Expand));
            assert_eq!(registration.step_kind(6), Some(StepKind::Expand));
            assert_eq!(registration.step_kind(7), Some(StepKind::Expand));
            assert_eq!(registration.step_kind(0), None);
            for version in 7..=12 {
                assert_eq!(registration.step_kind(version), Some(StepKind::Expand));
            }
            assert_eq!(registration.step_kind(13), None);
            assert_eq!(registration.migration_digest().len(), 64);
        }
        assert_ne!(
            INFERENCE_SQLITE.migration_digest(),
            INFERENCE_POSTGRES.migration_digest()
        );
    }

    #[test]
    fn every_hv_inferenced_root_has_sqlite_and_servers_have_postgres_with_no_overlap() {
        assert_eq!(
            INFERENCE_SQLITE.compositions,
            &[
                Composition::StandaloneThrottle,
                Composition::StandaloneRocket,
                Composition::IntegratedLocal
            ]
        );
        for composition in INFERENCE_POSTGRES.compositions {
            assert!(!INFERENCE_SQLITE.compositions.contains(composition));
        }
        assert!(INFERENCE_POSTGRES
            .compositions
            .contains(&Composition::TeamServer));
        assert_eq!(ROOT, "hv-inferenced");
    }
}
