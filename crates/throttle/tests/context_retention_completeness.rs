//! Retention-classification completeness for DM-CONTEXT-INDEX v1
//! (`docs/master-datamodel.md` §8.2): EVERY user table in a migrated context
//! store must carry an explicit retention class and written justification, and
//! the classification map must name no table the store does not create. A new
//! table cannot land without deciding — here — how its rows stay bounded.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use throttle::context::store::ContextStore;

/// The three retention contracts a context table may hold. The classification
/// itself is the contract: `PrunedByGc` tables bind Wave 4's GC to sweep them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Retention {
    /// Row count is structurally bounded by design (keys, config, or schema).
    BoundedByDesign,
    /// Rows accumulate and are reclaimed by the Wave-4 GC sweep.
    PrunedByGc,
    /// Rows are permanent by contract and must never be deleted.
    PermanentByContract,
}

/// name -> (class, one-line written justification). This map IS the retention
/// contract; keep it in lockstep with `src/context/migrate.rs`.
fn classification() -> BTreeMap<&'static str, (Retention, &'static str)> {
    BTreeMap::from([
        (
            "sessions",
            (
                Retention::PermanentByContract,
                "registry stubs are the permanent identity record; deletion resolves to \
                 tombstone stubs, never to row removal (restore design §1)",
            ),
        ),
        (
            "alias_tombstones",
            (
                Retention::PermanentByContract,
                "retired aliases/names are never recycled, so their reservation rows must \
                 outlive every session that could collide with them",
            ),
        ),
        (
            "terminal_binding_tombstones",
            (
                Retention::PermanentByContract,
                "retired terminal bindings stay tombstoned so a re-imported manifest can \
                 never silently resurrect an old binding identity",
            ),
        ),
        (
            "harness_bindings",
            (
                Retention::BoundedByDesign,
                "PRIMARY KEY(session_ulid, harness): at most one row per session per \
                 closed four-harness enum",
            ),
        ),
        (
            "settings",
            (
                Retention::BoundedByDesign,
                "key-value store keyed by a small fixed set of setting names; one row \
                 per key by PRIMARY KEY",
            ),
        ),
        (
            "session_terminal_links",
            (
                Retention::BoundedByDesign,
                "live links are bounded per session by its terminals; unlinked-history \
                 rows are capped by a later slice's per-session cap — bounded is the \
                 contract that cap must satisfy, not a property this slice enforces",
            ),
        ),
        (
            "native_observations",
            (
                Retention::PrunedByGc,
                "resolved observation rows are replayable evidence, not identity; the \
                 Wave-4 GC sweeps them — this classification is that contract",
            ),
        ),
        (
            "tmux_observations",
            (
                Retention::PrunedByGc,
                "ended tmux pane observations lose relevance once unlinked; Wave-4 GC \
                 prunes them like native_observations",
            ),
        ),
        (
            "workspace_terminal_bindings",
            (
                Retention::BoundedByDesign,
                "one row per (workspace_key, binding_id) declared by the workspace \
                 manifest; the manifest bounds the population",
            ),
        ),
        (
            "workspace_import_runs",
            (
                Retention::PrunedByGc,
                "import-run audit rows accumulate per import; Wave-4 GC prunes completed \
                 runs past the retention horizon",
            ),
        ),
        (
            "context_schema_migrations",
            (
                Retention::BoundedByDesign,
                "exactly one row per applied schema version, bounded by the declared \
                 migration list",
            ),
        ),
    ])
}

#[test]
fn every_context_table_is_classified_and_every_classification_is_real() {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "throttle_context_retention_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod scratch dir");
    }

    let store = ContextStore::open(&dir, 1_000).expect("open migrated store");
    drop(store);
    let conn = ContextStore::open_read_only(&dir).expect("read-only conn");

    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .expect("prepare");
    let tables: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    drop(stmt);
    drop(conn);

    let map = classification();
    for table in &tables {
        assert!(
            map.contains_key(table.as_str()),
            "table {table} exists in the migrated store but has no retention \
             classification — classify it (with justification) before it can ship"
        );
    }
    for (name, (class, justification)) in &map {
        assert!(
            tables.iter().any(|t| t == name),
            "classified table {name} ({class:?}) is missing from the migrated store — \
             remove the stale classification or fix the migration"
        );
        assert!(
            !justification.trim().is_empty(),
            "{name}: a classification without a written justification is not a contract"
        );
    }
    assert_eq!(
        tables.len(),
        map.len(),
        "table set and classification map must match exactly"
    );

    std::fs::remove_dir_all(&dir).ok();
}
